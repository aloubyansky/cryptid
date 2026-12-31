package io.github.aloubyansky.cryptid.bytecode;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Predicate;

import io.github.aloubyansky.cryptid.program.CalledMethod;
import io.github.aloubyansky.cryptid.program.ClassInfo;
import io.github.aloubyansky.cryptid.program.JarCache;
import io.github.aloubyansky.cryptid.program.JarModels;
import io.smallrye.classfile.ClassModel;
import io.smallrye.classfile.CodeElement;
import io.smallrye.classfile.MethodModel;
import io.smallrye.classfile.Opcode;
import io.smallrye.classfile.instruction.ArrayStoreInstruction;
import io.smallrye.classfile.instruction.ConstantInstruction;
import io.smallrye.classfile.instruction.FieldInstruction;
import io.smallrye.classfile.instruction.InvokeInstruction;
import io.smallrye.classfile.instruction.NewObjectInstruction;

/**
 * Coordinates fixpoint bytecode analysis of a set of classes over {@link AVal}s, delegating
 * intraprocedural interpretation to {@link MethodInterpreter} through {@link Reads} and
 * classfile storage/indexing to {@link JarModels}.
 *
 * <p>
 * Field values are analyzed flow-insensitively: a field's value is the union of all values
 * stored into it anywhere, computed to a fixpoint over all classes. That resolves constants held
 * in fields, including assignment cycles between fields.
 *
 * <p>
 * A field read on objects of known allocation sites keeps which objects it was read from: the
 * parameters stored into the field are tagged with those sites ({@link AVal.StoredParam#objects}),
 * so that they resolve through the calls that created and set up those objects, not through every
 * caller of the storing method. A read on objects that only calls to opaque methods return, e.g. a
 * {@code Map.get}, gives nothing, and is counted ({@link CallResolver.Closure#unknownOriginReads}). Reads on other
 * receivers, e.g. a parameter, get the field's value over all objects.
 *
 * <p>
 * Constants a method returns reach its call sites the same way, in the same fixpoint, where the
 * call can only run that method: static, private and final methods, and methods of final classes.
 * A method returning its parameter returns the caller's argument.
 */
public final class Analyzer {

    /**
     * A method's call sites and what it may return.
     *
     * @param className the class
     * @param method the method, {@code owner.name+descriptor}
     * @param sourceFile the class's source file, with its package path
     * @param calls the call sites, in bytecode order
     * @param returned what the method may return: the objects (origins of this method) and the
     *        parameters it returns; unknown for methods returning nothing or a primitive
     */
    public record MethodResult(String className, String method, String sourceFile, List<CallSite> calls, AVal returned) {
    }

    /**
     * Fixpoint-only state of an {@link Analyzer}, separated from settled values so it can be
     * released for GC once settling is complete.
     */
    private static final class Fixpoint {
        /** The methods interpreted, as units, what each read, and those to interpret again. */
        final Worklist worklist = new Worklist();
        /** Per method, the sorted keys its latest interpretation read. */
        final Map<String, long[]> readsByMethod = new HashMap<>();
        /** What the interpretation under way reads: key -> version when first read; {@code null} when idle. */
        Map<Long, Long> reading;
        /** The unit being interpreted, or -1. */
        int current = -1;
        /** Methods whose latest interpretation returned only {@link AVal#PENDING}. */
        final Set<String> pendingReturns = new HashSet<>();
        /** Writer -> fields read as pending while it wasn't interpreted yet. */
        final Map<String, Set<String>> awaitedWriters = new HashMap<>();
        /** Units stopped at {@link #MAX_INTERPRETATIONS}. */
        final Set<Integer> capped = new HashSet<>();
        /** Counts changes to what interpretations read. */
        long version;
        /** Key -> version it last changed at. */
        final Map<Long, Long> changedAt = new HashMap<>();
        /** Names of fields and methods, numbered for {@link #key}. */
        final Map<String, Integer> names = new HashMap<>();
        /** The names by their ids in {@link #names}. */
        final List<String> nameList = new ArrayList<>();
        /** Methods other artifacts read the summaries of. */
        final Set<String> exported = new HashSet<>();
        /** Static fields other artifacts read, and their writer methods -> fields. */
        final Set<String> exportedFields = new HashSet<>();
        final Map<String, Set<String>> exportedFieldWriters = new HashMap<>();

        /** Encodes a named dependency key of the given kind. */
        long key(int kind, String name) {
            Integer id = names.get(name);
            if (id == null) {
                id = nameList.size();
                names.put(name, id);
                nameList.add(name);
            }
            return Analyzer.key(kind, id);
        }

        /** Records that a dependency key changed and queues its readers. */
        void changed(long key) {
            changedAt.put(key, ++version);
            worklist.changed(key);
        }

        /** Records that the interpretation under way read a dependency key. */
        void read(long key) {
            if (!reading.containsKey(key)) {
                reading.put(key, changedAt.getOrDefault(key, 0L));
            }
        }

        /** Records that the interpretation under way read something named. */
        void read(int kind, String name) {
            read(key(kind, name));
        }
    }

    /** Specializations evaluated for one call at most. */
    static final int MAX_COMBINATIONS = 16;
    /** The calls down from a method interpreted for objects' classes that are, too. */
    private static final int MAX_CALLS_DOWN = 8;

    /** Interpretations of a method in one {@link #analyze}, at most. */
    private static final int MAX_INTERPRETATIONS = 20;

    private final JarModels models;
    private final Map<String, AVal> fields = new HashMap<>();
    /** What's recorded of calls besides what they're given. */
    private MethodInterpreter.Recorded recorded = MethodInterpreter.Recorded.NOTHING;
    /** What methods of other artifacts return. */
    private ExternalReturns externalReturns = ExternalReturns.NONE;
    /** The classes of all artifacts, see {@link #analyzedClasses(Set)}. */
    private Set<String> analyzedClasses = Set.of();
    /** Constant-bound specialization caches and enum/switch tables, created lazily on first use. */
    private Specializer specializer;
    /** allocation site -> the enum constant its object is, stored into its field by the enum's static initializer */
    private final Map<Integer, StaticField> enumObjects = new HashMap<>();

    /** The objects of the analysis: allocations, what exact methods return, map entries. */
    private final Heap heap = new Heap(new Heap.Changes() {
        @Override
        public void changed(int kind, int id) {
            fixpoint.changed(key(kind, id));
        }

        @Override
        public void changed(int kind, String name) {
            fixpoint.changed(fixpoint.key(kind, name));
        }
    }, site -> this.numbering.methodOf(site));
    /** What's found, for who asks once the fixpoint is reached, and the objects as they see them. */
    private final Reads settled = new SettledReads();
    private final HeapView objects = new HeapView(settled);
    /**
     * The latest interpretation of each method interpreted since last taken, {@code null} for one that failed; or {@code null}
     * if nobody takes them.
     */
    private Map<String, MethodInterpreter.Interpretation> latest;
    /** What's found, for a method interpreted for a question. */
    private final Reads questionReads = new QuestionReads();
    /** What's found so far, for the method being interpreted, and the objects as they're published. */
    private final Reads reads = new FixpointReads();
    private final HeapView published = new HeapView(reads);
    /** method -> the constants it may return, and the parameters it may return unchanged */
    private final Map<String, AVal> returns = new HashMap<>();
    /** method -> the objects it returns, for callers in other artifacts, see {@link AVal.Passed#objects} */
    private final Map<String, Set<AVal.Ref>> returnedObjects = new HashMap<>();
    /** Methods returning their receiver, as interpreted, e.g. a builder's setters. */
    private final Set<String> returnsReceiver = new HashSet<>();
    /** Static fields the interpretation under way stored objects into. */
    private final Set<String> storedStatics = new HashSet<>();
    /** Per method, its latest settled interpretation result. */
    private final Map<String, MethodResult> results = new HashMap<>();
    /**
     * Fixpoint-only state (worklist, read-dependency tables, version maps, export listeners),
     * created lazily when settling begins.
     */
    private Fixpoint fixpoint;
    /**
     * Configuration, kept out of {@link Fixpoint}: who's told when a method other artifacts read is
     * interpreted, or a static field they read settles.
     */
    private Consumer<String> onExported;
    private Consumer<String> onExportedField;
    /** Kinds of what interpretations read, besides the heap's ({@link Heap#ORIGIN} and on). */
    private static final int FIELD = 1;
    private static final int RETURN = 2;
    private static final int RETURNS_RECEIVER = 3;
    /** What a method of another artifact returns; {@link Heap}'s kinds follow {@link #RETURNS_RECEIVER}. */
    private static final int EXTERNAL = 8;
    /** What a static field of another artifact holds. */
    private static final int EXTERNAL_FIELD = 9;
    /** What a field holds in which object. */
    private static final int HELD = 10;

    /** Numbers new sites: alone, unless told the program's ({@link #siteIds(SiteIds.Numbering)}). */
    private SiteIds.Numbering numbering = new SiteIds().of(null);
    /** Stable ids for allocation and call sites, by method and element index. */
    private final Map<String, Integer> siteIds = new HashMap<>();
    /** Interpretations again by the last {@link #analyze}, and whether it reached its fixpoint. */
    private int rounds;
    private int cappedCount;
    /** Method -> how many of its instructions read a field of objects of unknown origin, if any do. */
    private final Map<String, Integer> unknownOriginReads = new HashMap<>();
    /** method -> the objects it's given whose fields it reads, see {@link MethodInterpreter.Interpretation#fieldsOf} */
    private final Map<String, MethodInterpreter.GivenOnes> fieldsOf = new HashMap<>();

    /** The methods whose bytecode couldn't be interpreted, as their latest interpretation finds. */
    private final Set<String> failed = new HashSet<>();

    /** Interpretations of methods by {@link #analyze}, each counted. */
    public long interpretations;

    /** Creates an analyzer with an empty {@link JarModels}. */
    public Analyzer() {
        this(new JarModels());
    }

    /**
     * Creates an analyzer over the classes of a JAR.
     *
     * @param models the classes, not used by another analyzer
     */
    public Analyzer(JarModels models) {
        this.models = models;
    }

    /**
     * Numbers the sites of the artifact among those of its program, before anything is interpreted.
     *
     * @param numbering the artifact's numbers
     */
    void siteIds(SiteIds.Numbering numbering) {
        this.numbering = numbering;
    }

    /**
     * Returns the classes this analyzer interprets methods of.
     *
     * @return the models
     */
    public JarModels models() {
        return models;
    }

    /**
     * Reads all class files under a directory.
     *
     * @param dir the directory
     * @throws IOException if a file can't be read
     */
    public void addClasses(Path dir) throws IOException {
        models.addClasses(dir);
    }

    /**
     * Has the order of calls recorded, for calls a test accepts and called more than once in a
     * method: which may run after which ({@link CallSite#ordered}), for telling alternatives on
     * exclusive branches apart. Off by default, since it walks each such method's control flow.
     *
     * @param calls the calls of interest, e.g. those of specified APIs
     */
    public void recordOrderOf(Predicate<CallSite> calls) {
        recorded = new MethodInterpreter.Recorded(calls, recorded.guards());
    }

    /**
     * Has the guards of calls recorded: the {@code String.equals} tests each call is reached
     * through with one result only ({@link CallSite#guards}), for reading registrations made in an
     * {@code if} on a parameter. Off by default, since it walks the control flow of each method
     * with such tests once per test.
     */
    public void recordGuards() {
        recorded = new MethodInterpreter.Recorded(recorded.orderOf(), true);
    }

    /**
     * Has calls to methods of other artifacts that a call runs exactly return what their summaries
     * there say, instead of nothing known: a summary not made yet gives no value yet, and its
     * readers are interpreted again when it changes ({@link #externalChanged}).
     *
     * @param returns the summaries
     */
    public void externalReturns(ExternalReturns returns) {
        this.externalReturns = returns;
    }

    /**
     * What a method a call runs exactly returns, as its interpretation by {@link #analyze} left
     * it, for callers in other artifacts.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @return its summary, or {@code null} if no call runs it exactly or it wasn't interpreted
     */
    AVal.Passed returnSummary(String method) {
        final AVal returned = models.isExact(method) ? returns.get(method) : null;
        return returned == null ? null
                : objects.leaving(returned, method, returnedObjects.getOrDefault(method, Set.of()));
    }

    /**
     * What an exact or dispatchable method returns, for publishing to callers in other artifacts.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @return its summary, or {@code null} if it wasn't summarized
     */
    ExternalReturns.Summary exportedSummary(String method) {
        if (!models.isExact(method) && !models.isDispatchable(method)) {
            return null;
        }
        final AVal returned = returns.get(method);
        if (returned == null) {
            return null;
        }
        final boolean recv = returnsReceiver.contains(method);
        final Set<String> types = !recv && HeapView.onlyAllocations(returned)
                ? objects.returnedTypes(method)
                : Set.of();
        return new ExternalReturns.Summary(
                objects.leaving(returned, method, returnedObjects.getOrDefault(method, Set.of())),
                recv, types);
    }

    /**
     * What a static field holds, as its writers' interpretations left it, for readers in other
     * artifacts.
     *
     * @param field the field, {@code owner.name}
     * @return its value, or {@code null} if nothing was stored into it
     */
    public AVal.Passed fieldSummary(String field) {
        final AVal v = fields.get(field);
        return v == null ? null : objects.leaving(v, null, objects.leavingObjects(v, null));
    }

    /**
     * Reads one class file and indexes its methods' code.
     *
     * @param bytes the class file's bytes; one whose class structure can't be parsed is skipped,
     *        while unreadable method code fails here
     */
    public void addClassFile(byte[] bytes) {
        models.addClassFile(bytes);
    }

    /**
     * Reads the base-version classes of a JAR, with their methods' code, so that a JAR with code
     * that can't be read fails here, not when an analyzer kept for other callers is asked later.
     *
     * @param jar the JAR
     * @param jars the JAR cache
     */
    public void addJar(Path jar, JarCache jars) {
        models.addJar(jar, jars);
    }

    /**
     * Returns the superclass, interfaces and declared methods of every class read, for resolving
     * called methods to their declaring class and calls through supertypes to their overrides.
     *
     * @return class infos by internal class name
     */
    public Map<String, ClassInfo> classInfos() {
        return models.classInfos();
    }

    /**
     * Returns the methods whose interpretation the values of some methods depend on: the methods
     * themselves, the methods storing into the fields they read, and the exact methods (static,
     * private, final, or of a final class) they call, transitively.
     *
     * @param roots methods, {@code owner.name+descriptor}
     * @return the closure, including the roots
     */
    public Set<String> closure(Collection<String> roots) {
        return models.closure(roots);
    }

    /**
     * Returns methods with the methods calling them, transitively, from the instructions alone.
     *
     * @param methods methods, {@code owner.name+descriptor}
     * @return the methods and their callers
     */
    public Set<String> withCallers(Collection<String> methods) {
        return models.withCallers(methods);
    }

    /**
     * Finds the methods with a call, or a method reference, that a test accepts, from the
     * instructions alone, without interpreting anything.
     *
     * @param test tests a call
     * @return the methods, {@code owner.name+descriptor}
     */
    public Set<String> methodsCalling(Predicate<CalledMethod> test) {
        return models.methodsCalling(test);
    }

    /**
     * Finds the methods with a call, or a method reference, that each of several tests accepts, in
     * one walk over the instructions.
     *
     * @param <K> the tests' keys
     * @param tests tests of a call, by key
     * @return the methods each test accepts a call of, {@code owner.name+descriptor}, by the
     *         test's key; a test accepting none has no entry
     */
    public <K> Map<K, Set<String>> methodsCalling(Map<K, Predicate<CalledMethod>> tests) {
        return models.methodsCalling(tests);
    }

    /**
     * The interpretations of methods again by the last {@link #analyze}, after their first: 0 if each
     * method was interpreted once, after what it depends on.
     *
     * @return the interpretations again
     */
    public int rounds() {
        return rounds;
    }

    /**
     * How many times methods were stopped at the cap of {@value #MAX_INTERPRETATIONS}
     * interpretations: in the last {@link #analyze}, or over the life of a site driven by
     * {@link #ask}, where a method stopped in two rounds counts twice.
     *
     * @return the methods stopped at the cap
     */
    public int cappedMethods() {
        return cappedCount;
    }

    /** Returns the lazy {@link Fixpoint} state, creating it on first use. */
    private Fixpoint fixpoint() {
        if (fixpoint == null) {
            fixpoint = new Fixpoint();
        }
        return fixpoint;
    }

    /**
     * Interprets all methods until field values reach a fixpoint.
     *
     * @return the call sites of every method
     */
    public List<MethodResult> analyze() {
        return analyze(null);
    }

    /**
     * Interprets a set of methods until field values reach a fixpoint. For the methods of a
     * {@link #closure}, the call sites are those interpreting all methods gives.
     *
     * @param methods the methods, {@code owner.name+descriptor}; {@code null} for all
     * @return the call sites of the methods interpreted, in class then method order
     */
    public List<MethodResult> analyze(Set<String> methods) {
        final Fixpoint fp = fixpoint();
        rounds = 0;
        final List<String> keys = new ArrayList<>();
        final List<String> fresh = new ArrayList<>();
        final List<Integer> freshUnits = new ArrayList<>();
        models.methods(null, method -> {
            if (methods == null || methods.contains(method)) {
                keys.add(method);
                final int unit = unitOf(method);
                if (!results.containsKey(method) && !fp.worklist.queued(unit)) {
                    fresh.add(method);
                    freshUnits.add(unit);
                }
            }
        });
        queueInOrder(fresh, freshUnits);
        cappedCount = 0;
        startCounting();
        runQueued();
        final List<MethodResult> out = new ArrayList<>(keys.size());
        for (String method : keys) {
            out.add(results.get(method));
        }
        return out;
    }

    /**
     * Queues methods not interpreted yet, in the order of their dependencies, groups depending on
     * each other together: values only grow, so a method interpreted after what it depends on is
     * interpreted once.
     */
    private void queueInOrder(List<String> fresh, List<Integer> freshUnits) {
        final Worklist worklist = fixpoint().worklist;
        DependencyOrder.visit(fresh, models, (group, from, to) -> {
            for (int i = from; i < to; i++) {
                worklist.addLast(freshUnits.get(group[i]));
            }
        });
    }

    /**
     * Starts an analysis: each unit interpreted {@value #MAX_INTERPRETATIONS} times at most from
     * now on, those an earlier analysis stopped at the cap queued again first.
     */
    private void startCounting() {
        final Fixpoint fp = fixpoint();
        fp.worklist.resetCounts();
        for (int unit : fp.capped) {
            fp.worklist.addLast(unit);
        }
        fp.capped.clear();
    }

    /**
     * Interprets the queued units until none is, each {@value #MAX_INTERPRETATIONS} times at most
     * in the analysis: since {@link #analyze} started, or since {@link #ask} brought methods not
     * asked for before, not counting anew for each message, so summaries changing each other across
     * artifacts stop at the cap.
     */
    void runQueued() {
        run();
    }

    /**
     * Interprets the queued units until none is: a unit is queued again when something its latest
     * interpretation read changes, a unit read before it's interpreted is queued first.
     */
    private void run() {
        final Fixpoint fp = fixpoint();
        for (int unit = fp.worklist.poll(); unit >= 0; unit = fp.worklist.poll()) {
            if (fp.worklist.count(unit) > MAX_INTERPRETATIONS) {
                if (fp.capped.add(unit)) {
                    cappedCount++;
                }
                continue;
            }
            if (results.containsKey(fp.worklist.method(unit))) {
                rounds++;
            }
            interpret(unit);
        }
    }

    /** Has the interpretations kept for {@link #takeLatest}. */
    void keepLatest() {
        latest = new HashMap<>();
    }

    /** The latest interpretation of each method interpreted since this was last called, {@code null} for one that failed. */
    Map<String, MethodInterpreter.Interpretation> takeLatest() {
        final Map<String, MethodInterpreter.Interpretation> taken = latest;
        latest = new HashMap<>();
        return taken;
    }

    /** The objects as published. */
    HeapView objects() {
        return objects;
    }

    /**
     * Queues methods with what they depend on not interpreted yet, as {@link #analyze} does,
     * without interpreting them: {@link #runQueued} does.
     *
     * @param methods the methods, {@code owner.name+descriptor}
     * @return the methods there's nothing to interpret for, e.g. not of the parsed classes
     */
    List<String> ask(Collection<String> methods) {
        final Fixpoint fp = fixpoint();
        final List<String> fresh = new ArrayList<>();
        final List<Integer> freshUnits = new ArrayList<>();
        for (String method : models.closure(methods)) {
            final int unit = unitOf(method);
            if (unit >= 0 && !results.containsKey(method) && !fp.worklist.queued(unit)) {
                fresh.add(method);
                freshUnits.add(unit);
            }
        }
        queueInOrder(fresh, freshUnits);
        // Counting for the cap starts anew here, where methods are asked for that weren't before
        // (a round asks for each once, and DemandCallIndex.request for each summary once), and not
        // for each batch of messages the site handles. Counting anew per batch let summaries
        // changing each other across artifacts go on without end; counting over the site's life
        // instead (worklist-improvements, 563f5a0) stopped a method read in many rounds at its
        // 20th interpretation for good, later rounds getting its old summary as final
        // (ExternalOrderTest.manyRoundsEachGetFinalValue and changesWithoutEndStopAtTheCap).
        startCounting();
        List<String> missing = List.of();
        for (String method : methods) {
            if (fp.worklist.id(method) < 0) {
                if (missing.isEmpty()) {
                    missing = new ArrayList<>();
                }
                missing.add(method);
            }
        }
        return missing;
    }

    /**
     * The interpretation of a method so far.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @return it, or {@code null} if it isn't interpreted
     */
    MethodResult result(String method) {
        return results.get(method);
    }

    /**
     * The interpretations of methods with those of the methods they depend on, all interpreted.
     *
     * @param methods the methods, {@code owner.name+descriptor}
     * @return the interpretations, in the order of the classes, and what's counted of them
     */
    CallResolver.Closure closureResults(Collection<String> methods) {
        final Set<String> closure = models.closure(methods);
        final Set<String> owners = new HashSet<>();
        for (String m : closure) {
            owners.add(m.substring(0, m.indexOf('.')));
        }
        final List<String> found = new ArrayList<>(closure.size());
        models.methods(owners, method -> {
            if (closure.contains(method)) {
                found.add(method);
            }
        });
        final List<MethodResult> interpreted = new ArrayList<>(found.size());
        int failures = 0;
        int unknownOrigin = 0;
        for (String method : found) {
            final MethodResult r = results.get(method);
            if (r != null) {
                interpreted.add(r);
                failures += failed.contains(method) ? 1 : 0;
                unknownOrigin += unknownOriginReads.getOrDefault(method, 0);
            }
        }
        return new CallResolver.Closure(interpreted, failures, unknownOrigin);
    }

    /**
     * Whether a method's bytecode couldn't be interpreted.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @return {@code true} if its latest interpretation failed
     */
    boolean failed(String method) {
        return failed.contains(method);
    }

    /**
     * Has a listener told when a method other artifacts read the summary of is interpreted.
     *
     * @param listener takes the method, {@code owner.name+descriptor}
     */
    void onExported(Consumer<String> listener) {
        onExported = listener;
    }

    /**
     * Tells the {@link #onExported} listener each time a method is interpreted from now on, to a
     * summary rather than nothing yet.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @return {@code true} if it's interpreted already, to a summary
     */
    boolean export(String method) {
        final Fixpoint fp = fixpoint();
        fp.exported.add(method);
        return results.containsKey(method) && !fp.pendingReturns.contains(method);
    }

    /**
     * Queues the readers of what methods of other artifacts return, their summaries having changed.
     *
     * @param calls the called methods, {@code owner.name+descriptor} as referenced
     */
    public void externalChanged(Collection<String> calls) {
        final Fixpoint fp = fixpoint();
        for (String call : calls) {
            fp.changed(fp.key(EXTERNAL, call));
        }
    }

    /**
     * Sets the classes of the whole program, whose methods are interpreted for the objects a
     * question is about.
     *
     * @param classes the classes, internal names
     */
    void analyzedClasses(Set<String> classes) {
        analyzedClasses = classes;
    }

    /**
     * Has a listener told when a static field other artifacts read is written or all its writers
     * have been interpreted.
     *
     * @param listener takes the field, {@code owner.name}
     */
    void onExportedField(Consumer<String> listener) {
        onExportedField = listener;
    }

    /**
     * Queues a static field's writers, as {@link #ask} does methods.
     *
     * @param field the field, {@code owner.name}
     * @return {@code true} if the field has no writers in this artifact
     */
    boolean askField(String field) {
        final List<String> writers = models.fieldWriters(field);
        if (writers.isEmpty()) {
            return true;
        }
        ask(writers);
        return false;
    }

    /**
     * Tells the {@link #onExportedField} listener when a static field's value is written or all
     * its writers have finished interpreting.
     *
     * @param field the field, {@code owner.name}
     * @return {@code true} if the field already has a value or all its writers are interpreted
     */
    boolean exportField(String field) {
        final Fixpoint fp = fixpoint();
        fp.exportedFields.add(field);
        final List<String> writers = models.fieldWriters(field);
        boolean allInterpreted = true;
        for (String w : writers) {
            fp.exportedFieldWriters.computeIfAbsent(w, k -> new HashSet<>()).add(field);
            if (!results.containsKey(w)) {
                allInterpreted = false;
            }
        }
        return fields.containsKey(field) || allInterpreted;
    }

    /**
     * Queues the readers of static fields of other artifacts, their values having changed.
     *
     * @param fields the fields, {@code owner.name}
     */
    public void externalFieldsChanged(Collection<String> fields) {
        final Fixpoint fp = fixpoint();
        for (String field : fields) {
            fp.changed(fp.key(EXTERNAL_FIELD, field));
        }
    }

    /**
     * Queues the readers of fields, what these hold in some object having changed.
     *
     * @param fields the fields, {@code owner.name}
     */
    void heldChanged(Collection<String> fields) {
        final Fixpoint fp = fixpoint();
        for (String field : fields) {
            fp.changed(fp.key(HELD, field));
        }
    }

    /** The unit of a method of the parsed classes, numbered on first use, or -1 if there's none. */
    private int unitOf(String method) {
        final int unit = fixpoint().worklist.id(method);
        return unit >= 0 ? unit : newUnit(method);
    }

    /** Interprets a unit, recording what it read. */
    private void interpret(int unit) {
        final Fixpoint fp = fixpoint();
        final ClassModel cm = fp.worklist.owner(unit);
        final MethodModel mm = fp.worklist.model(unit);
        final String method = fp.worklist.method(unit);
        final String className = cm.thisClass().asInternalName();
        final String source = JarModels.sourceFile(cm, className);
        final Map<Long, Long> read = new HashMap<>();
        fp.reading = read;
        fp.current = unit;
        unknownOriginReads.remove(method);
        fieldsOf.remove(method);
        failed.remove(method);
        final List<CallSite> calls = new ArrayList<>();
        // a method without code returns what code outside the analysis gives
        AVal returned = AVal.unknown(AVal.Unknown.of(AVal.Cause.CALL, method, method, -1));
        interpretations++;
        final long[] readKeys;
        final long[] readBefore;
        try {
            if (mm.code().isPresent()) {
                try {
                    final MethodInterpreter.Interpretation in = MethodInterpreter.interpret(
                            reads, method, source, mm, mm.code().get(), null, null, recorded);
                    calls.addAll(in.calls());
                    returned = in.returned();
                    if (in.unknownOriginReads() > 0) {
                        unknownOriginReads.put(method, in.unknownOriginReads());
                    }
                    if (!in.fieldsOf().none()) {
                        fieldsOf.put(method, in.fieldsOf());
                    }
                    // first, as finding the arrays and maps stored into follows what its calls give
                    heap.publish(in.origins());
                    apply(in, method);
                } catch (RuntimeException e) {
                    failed.add(method);
                    if (latest != null) {
                        latest.put(method, null);
                    }
                    returned = AVal.unknown(AVal.Unknown.of(AVal.Cause.LIMIT, "failed", method, -1));
                }
            }
            if (returned != AVal.PENDING && (models.isExact(method) || models.isDispatchable(method))) {
                // Must be here: what it reads makes the method interpreted, and its summary published, again
                // when the objects change, e.g. a method it returns the result of returns another; and after
                // its origins are published, or they would count as such a change.
                returnedObjects.put(method, published.leavingObjects(returned, method));
            }
            for (String field : storedStatics) {
                published.leavingObjects(fields.get(field), null);
            }
            storedStatics.clear();
            if (read.isEmpty()) {
                readKeys = NO_READS;
            } else {
                readKeys = new long[read.size()];
                int i = 0;
                for (long k : read.keySet()) {
                    readKeys[i++] = k;
                }
                Arrays.sort(readKeys);
            }
            readBefore = fp.readsByMethod.put(method, readKeys);
            results.put(method, new MethodResult(className, method, source, calls, returned));
        } finally {
            fp.reading = null;
            fp.current = -1;
        }
        if (returned == AVal.PENDING) {
            // not a summary that's no value: its readers keep reading nothing yet
            fp.pendingReturns.add(method);
        } else {
            fp.pendingReturns.remove(method);
            if (models.isExact(method) || models.isDispatchable(method)) {
                putReturn(method, returned);
            }
        }
        if (returned.mayBeThis() && returnsReceiver.add(method)) {
            fp.changed(fp.key(RETURNS_RECEIVER, method));
        }
        // fields read as nothing yet, waiting for it, that it stored nothing into: read again
        final Set<String> awaited = fp.awaitedWriters.remove(method);
        if (awaited != null) {
            for (String field : awaited) {
                if (!fields.containsKey(field)) {
                    fp.changed(fp.key(FIELD, field));
                }
            }
        }
        if (onExported != null && fp.exported.contains(method) && !fp.pendingReturns.contains(method)) {
            onExported.accept(method);
        }
        if (onExportedField != null) {
            final Set<String> expFields = fp.exportedFieldWriters.get(method);
            if (expFields != null) {
                for (String field : expFields) {
                    if (fields.containsKey(field) || allWritersInterpreted(field)) {
                        onExportedField.accept(field);
                    }
                }
            }
        }
        fp.worklist.reads(unit, readBefore == null ? NO_READS : readBefore, readKeys);
        // what it read and changed after reading it, itself included, makes it stale at once
        for (Map.Entry<Long, Long> e : read.entrySet()) {
            if (fp.changedAt.getOrDefault(e.getKey(), 0L) > e.getValue()) {
                fp.worklist.addLast(unit);
                break;
            }
        }
    }

    /** Whether every writer of a field in this artifact has been interpreted at least once. */
    private boolean allWritersInterpreted(String field) {
        for (String w : models.fieldWriters(field)) {
            if (!results.containsKey(w)) {
                return false;
            }
        }
        return true;
    }

    private static final long[] NO_READS = {};

    /**
     * Whether a method read during an interpretation hasn't been interpreted yet, queuing it to be
     * interpreted next, after its dependencies not interpreted yet: what it gives counts as nothing
     * yet, and its reader is queued again once it's interpreted, through what it read.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @return {@code true} if it's queued, or is the method being interpreted
     */
    private boolean awaited(String method) {
        final Fixpoint fp = fixpoint;
        final int unit = unitOf(method);
        if (unit < 0) {
            return false;
        }
        if (results.containsKey(method)) {
            return false;
        }
        if (unit == fp.current || fp.worklist.queued(unit)) {
            return true;
        }
        // it and its dependencies not interpreted yet, these first
        final List<String> found = new ArrayList<>();
        final Set<String> seen = new HashSet<>();
        found.add(method);
        seen.add(method);
        for (int i = 0; i < found.size(); i++) {
            models.dependencies(found.get(i), dep -> {
                if (!results.containsKey(dep) && seen.add(dep) && unitOf(dep) >= 0) {
                    found.add(dep);
                }
            });
        }
        final int[] order = new int[found.size()];
        final int[] n = { 0 };
        DependencyOrder.visit(found, models, (group, from, to) -> {
            for (int i = from; i < to; i++) {
                order[n[0]++] = fp.worklist.id(found.get(group[i]));
            }
        });
        for (int i = n[0] - 1; i >= 0; i--) {
            if (order[i] != fp.current) {
                fp.worklist.addFirst(order[i]);
            }
        }
        return true;
    }

    /** A unit for a method of the parsed classes, or -1 if there's none. */
    private int newUnit(String method) {
        final int dot = method.lastIndexOf('.', method.indexOf('('));
        if (dot < 0) {
            return -1;
        }
        final String owner = method.substring(0, dot);
        final ClassModel cm = models.classModel(owner);
        final MethodModel mm = cm == null ? null : models.findMethod(owner, method.substring(dot + 1));
        return mm == null ? -1 : fixpoint().worklist.unit(method, cm, mm);
    }

    /**
     * Reads a registry: a map held in a static field, and the fields of the objects stored in it,
     * by key.
     *
     * @param mapField the map's field, {@code internal/Owner.field}
     * @param valueFields the fields of the stored objects, {@code internal/Owner.field}
     * @return key -> field -> the constants the objects stored under the key hold in it, keys in
     *         their string order; empty if the map has no entry with a constant key
     */
    public Map<Object, Map<String, Set<Object>>> readRegistry(String mapField, List<String> valueFields) {
        final Set<String> roots = new HashSet<>(models.mapPutters(mapField));
        roots.addAll(models.fieldWriters(mapField));
        for (String f : valueFields) {
            roots.addAll(models.fieldWriters(f));
            final String owner = f.substring(0, f.lastIndexOf('.'));
            final ClassModel cm = models.classModel(owner);
            if (cm != null) {
                for (MethodModel mm : cm.methods()) {
                    if (mm.methodName().stringValue().equals("<init>")) {
                        roots.add(owner + ".<init>" + mm.methodType().stringValue());
                    }
                }
            }
        }
        final List<MethodResult> results = analyze(closure(roots));
        final ObjectCalls calls = new ObjectCalls(results, null, null, "");
        final Map<Object, Map<String, Set<Object>>> registry = new TreeMap<>(Comparator.comparing(String::valueOf));
        final AVal map = fields.get(mapField);
        if (map == null) {
            return registry;
        }
        for (int m : objects.allocationsOf(map)) {
            for (Map.Entry<Object, AVal> e : heap.entries(m).entrySet()) {
                final List<Integer> stored = objects.allocationsOf(e.getValue());
                final Map<String, Set<Object>> row = registry.computeIfAbsent(e.getKey(), k -> new TreeMap<>());
                for (String field : valueFields) {
                    final Set<Object> consts = row.computeIfAbsent(field,
                            k -> new TreeSet<>(Comparator.comparing(String::valueOf)));
                    final AVal value = fields.getOrDefault(field, AVal.UNKNOWN);
                    for (AVal.StoredParam p : value.stored()) {
                        for (int o : stored) {
                            final List<Callers.Hit> hits = new ArrayList<>();
                            calls.expand(new AVal.StoredParam(p.method(), p.index(), List.of(new AVal.Alloc(o))),
                                    new HashSet<>(), hits, new LinkedHashSet<>());
                            hits.forEach(h -> consts.add(h.value()));
                        }
                    }
                }
            }
        }
        return registry;
    }

    /**
     * A field read on the receiver of a method, as one of this analysis's calls to the method sees
     * it.
     *
     * @param stored the stored parameter, tagged with the receiver
     * @param call the call to the method
     * @param caller the calling method
     * @return the stored parameters, in the caller's terms
     */
    public synchronized Set<AVal.StoredParam> onReceiver(AVal.StoredParam stored, CallSite call, String caller) {
        final AVal v = new AVal(Set.of(), AVal.Completeness.EXACT, 0, Set.of(stored), Set.of());
        return objects.onCall(v, call.receiver(), call.args(), call.signature(), caller, call.id()).stored();
    }

    /**
     * What a lookup by a method's parameters may return where no call says what they are.
     *
     * @param key the lookup's pending key, of this analysis
     * @return the objects the map holds, ascending
     */
    synchronized List<AVal.Ref> rows(AVal.PendingKey key) {
        return objects.rows(key);
    }

    /**
     * The constants a value is, if only those: its constants, or the enum constants its objects
     * are, named by their fields; {@code null} otherwise.
     *
     * @param v the value
     * @return the constants, or {@code null}
     */
    public Set<Object> constantsOf(AVal v) {
        final Set<Object> c = v.exactConsts();
        if (c != null || v.params() != 0 || !v.stored().isEmpty() || !v.consts().isEmpty() || v.objects().isEmpty()) {
            return c;
        }
        final Set<Object> named = new HashSet<>();
        for (AVal.Ref o : v.objects()) {
            final StaticField f = o instanceof AVal.Alloc a ? enumObjects.get(a.site()) : null;
            if (f == null) {
                return null;
            }
            named.add(f);
        }
        return named;
    }

    /** Returns the lazy {@link Specializer}, creating it on first use. */
    private Specializer specializer() {
        if (specializer == null) {
            specializer = new Specializer();
        }
        return specializer;
    }

    /**
     * The call sites of a method interpreted with constants for some of its parameters, without
     * mutating fields, the heap, or return summaries.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @param bound per parameter index, the constant it's given, or {@code null} to leave it a
     *        parameter
     * @return its call sites, each with its {@link CallSite#index}, or {@code null} if it can't be
     *         interpreted
     */
    public List<CallSite> specializedCalls(String method, Object[] bound) {
        final MethodInterpreter.Interpretation in = specializer().interpret(method, Constants.ofParams(bound));
        return in == null ? null : in.calls();
    }

    /**
     * The call sites of a method interpreted with constants given to fields stored from the
     * parameters of {@code storedIn}.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @param bound per parameter index of {@code storedIn}, the constant it's given, or {@code null}
     * @param storedIn the method storing the fields from its parameters
     * @return its call sites, or {@code null} if it can't be interpreted
     */
    public List<CallSite> specializedCalls(String method, Object[] bound, String storedIn) {
        if (storedIn == null) {
            return specializedCalls(method, bound);
        }
        final MethodInterpreter.Interpretation in = specializer().interpret(method, new Constants(null, storedIn, bound));
        return in == null ? null : in.calls();
    }

    /**
     * The objects a value of a method may be, the method itself being called with some.
     *
     * @param value the value
     * @param given the objects the method is given
     * @return the objects, by class, or {@code null} if not all classes are known
     */
    synchronized Map<String, Set<Integer>> objectsOf(AVal value, GivenObjects given) {
        return new HeapView(settled, Map.of(), given).objectsOf(value);
    }

    /** The objects a method is given whose fields it reads that may hold several names or sizes. */
    synchronized MethodInterpreter.GivenOnes fieldsOf(String method) {
        return fieldsOf.getOrDefault(method, MethodInterpreter.GivenOnes.NONE);
    }

    /**
     * The call sites of a method interpreted for objects it is given, as {@link
     * #specializedCalls} does with constants.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @param given the objects
     * @return its call sites, or {@code null} if it can't be interpreted
     */
    synchronized List<CallSite> callsGiven(String method, GivenObjects given) {
        final MethodInterpreter.Interpretation in = specializer().interpret(method, given);
        return in == null ? null : in.calls();
    }

    /**
     * What a method returns interpreted for objects it is given.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @param given the objects
     * @return what it returns, or {@code null} if it can't be interpreted
     */
    synchronized AVal.Passed returnGiven(String method, GivenObjects given) {
        final MethodInterpreter.Interpretation in = specializer().interpret(method, given);
        return in == null ? null : new HeapView(settled, in.origins()).leaving(in.returned(), method, Set.of());
    }

    /**
     * What a method returns interpreted with constants for some of its parameters.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @param bound per parameter index, the constant it's given, or {@code null}
     * @return what it returns, or {@code null} if it can't be interpreted
     */
    public AVal.Passed specializedReturn(String method, Object[] bound) {
        final MethodInterpreter.Interpretation in = specializer().interpret(method, Constants.ofParams(bound));
        return in == null ? null : new HeapView(settled, in.origins()).leaving(in.returned(), method, Set.of());
    }

    /**
     * The constants arguments give the parameters of a mask, each combination once, or {@code null}
     * if none is bound or there are more than {@link #MAX_COMBINATIONS}.
     *
     * @param args the arguments, by parameter index
     * @param mask the parameters to bind
     * @return the combinations, or {@code null}
     */
    public List<Object[]> combinations(AVal[] args, long mask) {
        List<Object[]> result = new ArrayList<>();
        result.add(new Object[args.length]);
        boolean any = false;
        for (int p = 0; p < args.length && p < AVal.MAX_PARAMS; p++) {
            if ((mask & (1L << p)) == 0) {
                continue;
            }
            final Set<Object> consts = constantsOf(args[p]);
            if (consts == null) {
                continue;
            }
            any = true;
            if (result.size() * consts.size() > MAX_COMBINATIONS) {
                return null;
            }
            final List<Object[]> next = new ArrayList<>(result.size() * consts.size());
            for (Object[] r : result) {
                for (Object c : consts) {
                    final Object[] b = r.clone();
                    b[p] = c;
                    next.add(b);
                }
            }
            result = next;
        }
        return any ? result : null;
    }

    /**
     * Where allocation and call sites are, for comparing interpretations.
     *
     * @return {@code method#element index} by site id
     */
    Map<Integer, String> siteKeys() {
        final Map<Integer, String> result = new HashMap<>();
        siteIds.forEach((key, id) -> result.put(id, key));
        return result;
    }

    // ---- fixpoint state and dependency tracking ----

    private static long key(int kind, int id) {
        return (long) kind << 40 | (id & 0xFFFFFFFFL);
    }

    /** Whether some of a field's writers in this JAR aren't interpreted yet, queuing them. */
    private boolean writersPending(String key) {
        boolean any = false;
        for (String writer : models.fieldWriters(key)) {
            if (awaited(writer)) {
                any = true;
                fixpoint.awaitedWriters.computeIfAbsent(writer, k -> new HashSet<>()).add(key);
            }
        }
        return any;
    }

    /**
     * Applies what a method stores. If it read what this changes, it's interpreted again, as any
     * other reader is.
     */
    private void apply(MethodInterpreter.Interpretation in, String method) {
        if (latest != null) {
            latest.put(method, in);
        }
        for (Store store : in.stores()) {
            if (store instanceof Store.ToField f) {
                putField(f.field(), f.value(), method, isItself(f.object()));
            } else if (store instanceof Store.ToStatic s) {
                putField(s.field(), s.value(), method, false);
                if (s.value().hasCreated()) {
                    storedStatics.add(s.field());
                }
            } else if (store instanceof Store.ToArray a) {
                heap.arrayStore(published.arraysIn(a.array()), a.value().storedBy(method, false), method);
            } else if (store instanceof Store.ToMap m && m.value().hasCreated()) {
                heap.put(published.allocationsOf(m.map()), m.key(), m.value().createdObjects());
            }
        }
        heap.leaked(in.leaving());
    }

    /** Whether an object is the method's receiver and nothing else. */
    private static boolean isItself(AVal object) {
        return object.mayBeThis() && !object.hasCreated() && object.params() == 0 && object.stored().isEmpty();
    }

    private void putField(String key, AVal stored, String method, boolean intoItself) {
        if (models.isEnumConstantField(key)) {
            final int dot = key.indexOf('.');
            if (method.length() == dot + ".<clinit>()V".length()
                    && method.startsWith(".<clinit>()V", dot)
                    && method.regionMatches(0, key, 0, dot)) {
                final StaticField constant = new StaticField(key.substring(0, dot), key.substring(dot + 1));
                for (AVal.Ref o : stored.objects()) {
                    if (o instanceof AVal.Alloc a) {
                        enumObjects.put(a.site(), constant);
                    }
                }
            }
        }
        final AVal v = stored.storedBy(method, intoItself);
        final AVal prev = fields.get(key);
        final AVal merged = prev == null ? v : prev.merge(v);
        if (prev == null || merged != prev) {
            fields.put(key, merged);
            if (fixpoint != null) {
                fixpoint.changed(fixpoint.key(FIELD, key));
            }
        }
    }

    private void putReturn(String method, AVal returned) {
        heap.returned(method, returned);
        final AVal v = new AVal(returned.consts(), returned.completeness(), returned.params(), returned.stored(), Set.of(),
                returned.selectors(), returned.causes(), returned.split());
        final AVal prev = returns.get(method);
        final AVal merged = prev == null ? v : prev.merge(v);
        if (prev == null || merged != prev) {
            returns.put(method, merged);
            if (fixpoint != null) {
                fixpoint.changed(fixpoint.key(RETURN, method));
            }
        }
    }

    /**
     * Lazy constant-bound specialization cache and enum/switch lookup tables, allocated only when
     * specialization or enum-ordinal inspection is requested on this artifact.
     */
    private final class Specializer {
        /** method and constants bound -> its interpretation specialized on them, {@code null} if it can't be */
        private final Map<String, MethodInterpreter.Interpretation> cache = new HashMap<>();
        /** keys being specialized on the call stack, to break cycles without storing a partial result */
        private final Set<String> inProgress = new HashSet<>();
        /** enum class -> its constants' ordinals, by name, read from its static initializer */
        private final Map<String, Map<String, Integer>> ordinals = new HashMap<>();
        /** switch map field, {@code owner.name} -> per ordinal of the enum it maps, the case */
        private final Map<String, Map<Integer, Integer>> switchMaps = new HashMap<>();

        /** Reads enum constant ordinals from {@code owner}'s static initializer, cached per enum class. */
        Map<String, Integer> enumOrdinals(String owner) {
            return ordinals.computeIfAbsent(owner, k -> {
                final Map<String, Integer> result = new HashMap<>();
                final List<CodeElement> code = models.staticInitializer(owner);
                String name = null;
                boolean afterNew = false;
                for (CodeElement el : code) {
                    if (el instanceof NewObjectInstruction n) {
                        final String alloc = n.className().asInternalName();
                        afterNew = alloc.equals(owner) || models.subclassOf(alloc, owner);
                        name = null;
                    } else if (afterNew && el instanceof ConstantInstruction ci) {
                        if (name == null && ci.constantValue() instanceof String str) {
                            name = str;
                        } else if (name != null && ci.constantValue() instanceof Integer i) {
                            result.putIfAbsent(name, i);
                            afterNew = false;
                        }
                    }
                }
                return result;
            });
        }

        /** Maps an enum ordinal to its synthetic switch case number, cached per switch map field. */
        Integer switchMapCase(String mapOwner, String mapName, int ordinal) {
            return switchMaps.computeIfAbsent(mapOwner + "." + mapName, k -> {
                final Map<Integer, Integer> cases = new HashMap<>();
                final List<CodeElement> code = models.staticInitializer(mapOwner);
                for (int i = 0; i + 4 < code.size(); i++) {
                    if (code.get(i) instanceof FieldInstruction m && m.opcode() == Opcode.GETSTATIC
                            && m.name().stringValue().equals(mapName)
                            && code.get(i + 1) instanceof FieldInstruction e && e.opcode() == Opcode.GETSTATIC
                            && code.get(i + 2) instanceof InvokeInstruction o && o.name().stringValue().equals("ordinal")
                            && code.get(i + 3) instanceof ConstantInstruction ci
                            && ci.constantValue() instanceof Integer value
                            && code.get(i + 4) instanceof ArrayStoreInstruction) {
                        final Integer of = enumOrdinals(e.owner().asInternalName()).get(e.name().stringValue());
                        if (of != null) {
                            cases.putIfAbsent(of, value);
                        }
                    }
                }
                return cases;
            }).get(ordinal);
        }

        /** Interprets a method with a caller's constants over what the fixpoint found, once for the same ones. */
        MethodInterpreter.Interpretation interpret(String method, Constants given) {
            return interpret(method, given.key(), settled, given, null);
        }

        /** Interprets a method for the objects given over what the fixpoint found, once for the same ones. */
        MethodInterpreter.Interpretation interpret(String method, GivenObjects given) {
            return interpret(method, given.key(), questionReads, null, given);
        }

        private MethodInterpreter.Interpretation interpret(String method, String input, Reads reads, Constants given,
                GivenObjects classes) {
            final String key = method + input;
            if (cache.containsKey(key)) {
                return cache.get(key);
            }
            if (!inProgress.add(key)) {
                // a cycle: its value over all paths
                return null;
            }
            MethodInterpreter.Interpretation in = null;
            final int dot = method.indexOf('.');
            final String owner = method.substring(0, dot);
            final String member = method.substring(dot + 1);
            final ClassModel cm = models.classModel(owner);
            final MethodModel mm = models.findMethod(owner, member);
            if (cm != null && mm != null && mm.code().isPresent()) {
                try {
                    in = MethodInterpreter.interpret(reads, method, JarModels.sourceFile(cm, owner), mm, mm.code().get(),
                            given, classes, recorded);
                } catch (RuntimeException e) {
                    in = null;
                }
            }
            inProgress.remove(key);
            // found without a method that isn't interpreted yet: it's asked again
            if (classes == null || !externalReturns.open()) {
                cache.put(key, in);
            }
            return in;
        }
    }

    /**
     * What's found so far, as it is: for interpreting a method with a caller's constants and for
     * questions, once the fixpoint is reached.
     */
    private class SettledReads implements Reads {

        @Override
        public JarModels models() {
            return models;
        }

        @Override
        public ExternalReturns externalReturns() {
            return externalReturns;
        }

        @Override
        public Map<String, Integer> enumOrdinals(String enumOwner) {
            return specializer().enumOrdinals(enumOwner);
        }

        @Override
        public Integer switchMapCase(String mapOwner, String mapName, int ordinal) {
            return specializer().switchMapCase(mapOwner, mapName, ordinal);
        }

        @Override
        public int siteId(String method, int index) {
            return siteIds.computeIfAbsent(method + "#" + index, k -> numbering.next(method));
        }

        @Override
        public boolean owns(int site) {
            return numbering.owns(site);
        }

        @Override
        public String methodOf(int site) {
            return numbering.methodOf(site);
        }

        @Override
        public AVal.PendingKey pendingKey(Heap.Pending pending) {
            return heap.pendingKey(pending);
        }

        @Override
        public Heap.Pending pending(AVal.PendingKey key) {
            return heap.pending(key);
        }

        @Override
        public AVal field(String field) {
            return fields.get(field);
        }

        /** Not known by now, it isn't waited for: any object's. */
        @Override
        public AVal held(String method, String field, Collection<Integer> objects, AVal value) {
            final AVal held = externalReturns.held(method, field, objects, value);
            return held == AVal.PENDING ? value : held;
        }

        @Override
        public AVal returned(String method) {
            return returns.get(method);
        }

        @Override
        public boolean returnsReceiver(String method) {
            return returnsReceiver.contains(method);
        }

        /** A summary not made by now isn't waited for: nothing is known of it. */
        @Override
        public ExternalReturns.Summary externalReturned(String callee) {
            final ExternalReturns.Summary s = externalReturns.returned(callee);
            return s == ExternalReturns.PENDING_SUMMARY ? null : s;
        }

        @Override
        public ExternalReturns.Summary externalDispatched(String target) {
            final ExternalReturns.Summary s = externalReturns.dispatched(target);
            return s == ExternalReturns.PENDING_SUMMARY ? null : s;
        }

        @Override
        public AVal.Passed externalField(String field) {
            final AVal.Passed p = externalReturns.field(field);
            return p == ExternalReturns.PENDING ? null : p;
        }

        @Override
        public AVal evaluated(String target, long selectors, AVal[] args, Constants given) {
            return forEach(combinations(args, selectors), bound -> {
                final MethodInterpreter.Interpretation in = specializer().interpret(target, given.forCallee(bound));
                return in == null ? null : in.returned();
            });
        }

        @Override
        public AVal returnedGiven(String target, AVal summary, GivenObjects classes) {
            if (!mayTellMore(summary, classes)) {
                return null;
            }
            final MethodInterpreter.Interpretation in = specializer().interpret(target, classes);
            return in == null ? null : in.returned();
        }

        @Override
        public AVal externalReturnedGiven(String target, AVal summary, GivenObjects classes) {
            if (!mayTellMore(summary, classes)) {
                return null;
            }
            final AVal.Passed p = externalReturns.returnedGiven(target, classes);
            return p == null ? null : AVal.of(p);
        }

        private boolean mayTellMore(AVal summary, GivenObjects classes) {
            return classes != GivenObjects.NONE && specializer().inProgress.size() < MAX_CALLS_DOWN
                    && GivenValues.mayTellMore(summary, analyzedClasses);
        }

        @Override
        public AVal externalEvaluated(String callee, long selectors, AVal[] args) {
            return forEach(combinations(args, selectors), bound -> {
                final AVal.Passed p = externalReturns.evaluated(callee, bound);
                return p == null ? null : AVal.of(p);
            });
        }

        /** What a method returns for any of the combinations, or {@code null} if that can't be told for one. */
        private AVal forEach(List<Object[]> combinations, Function<Object[], AVal> returned) {
            if (combinations == null) {
                return null;
            }
            AVal result = AVal.NONE;
            for (Object[] bound : combinations) {
                final AVal v = returned.apply(bound);
                if (v == null) {
                    return null;
                }
                result = result.merge(v);
            }
            return result;
        }

        @Override
        public Origin origin(int site) {
            return heap.origin(site);
        }

        @Override
        public void originRead(int site) {
            // nothing waits for it to change
        }

        @Override
        public Set<Integer> returnedObjects(String method) {
            return heap.returnedObjects(method);
        }

        @Override
        public AVal elements(int array) {
            return heap.elements(array);
        }

        @Override
        public boolean leaked(int array) {
            return heap.leaked(array);
        }

        @Override
        public Map<Object, AVal> entries(int map) {
            return heap.entries(map);
        }

        @Override
        public AVal anyKey(int map) {
            return heap.anyKey(map);
        }
    }

    /**
     * What's found, for interpreting a method for a question: it may call what the fixpoint had no
     * reason to interpret, which is asked for.
     */
    private final class QuestionReads extends SettledReads {

        @Override
        public AVal held(String method, String field, Collection<Integer> objects, AVal value) {
            return externalReturns.heldOnceKnown(method, field, objects, value);
        }

        @Override
        public AVal returned(String method) {
            final AVal returned = super.returned(method);
            if (returned == null && !results.containsKey(method)
                    && (models.isExact(method) || models.isDispatchable(method))) {
                externalReturns.need(method);
            }
            return returned;
        }

        @Override
        public ExternalReturns.Summary externalReturned(String callee) {
            return needed(externalReturns.returned(callee), callee);
        }

        @Override
        public ExternalReturns.Summary externalDispatched(String target) {
            return needed(externalReturns.dispatched(target), target);
        }

        private ExternalReturns.Summary needed(ExternalReturns.Summary summary, String method) {
            if (summary != ExternalReturns.PENDING_SUMMARY) {
                return summary;
            }
            externalReturns.need(method);
            return null;
        }
    }

    /**
     * What's found so far, for the method being interpreted by the fixpoint: what it reads is
     * noted, so that it's interpreted again when that changes, and what isn't made yet is queued
     * and gives nothing yet.
     */
    private final class FixpointReads extends SettledReads {

        @Override
        public AVal field(String field) {
            fixpoint.read(FIELD, field);
            final AVal v = super.field(field);
            // nothing stored yet by writers not interpreted yet: nothing yet, rather than open
            return v == null && writersPending(field) ? AVal.PENDING : v;
        }

        @Override
        public AVal held(String method, String field, Collection<Integer> objects, AVal value) {
            fixpoint.read(HELD, field);
            final AVal held = externalReturns.held(method, field, objects, value);
            if (held == AVal.PENDING) {
                externalReturns.requestHeld(field);
            }
            return held;
        }

        @Override
        public AVal returned(String method) {
            fixpoint.read(RETURN, method);
            final AVal returned = super.returned(method);
            // a method returning a summary that isn't interpreted yet: nothing yet, rather than open
            final boolean pending = (models.isExact(method) || models.isDispatchable(method))
                    && (awaited(method) || fixpoint.pendingReturns.contains(method));
            return returned == null && pending ? AVal.PENDING : returned;
        }

        @Override
        public boolean returnsReceiver(String method) {
            fixpoint.read(RETURNS_RECEIVER, method);
            // String and int methods can't return their receiver (a parsed class isn't java/lang/String)
            if (!method.endsWith(")Ljava/lang/String;") && !method.endsWith(")I")
                    && (models.isExact(method) || models.isDispatchable(method))) {
                awaited(method);
            }
            return super.returnsReceiver(method);
        }

        @Override
        public ExternalReturns.Summary externalReturned(String callee) {
            fixpoint.read(EXTERNAL, callee);
            return requested(externalReturns.returned(callee), callee);
        }

        @Override
        public ExternalReturns.Summary externalDispatched(String target) {
            fixpoint.read(EXTERNAL, target);
            return requested(externalReturns.dispatched(target), target);
        }

        /** Asks for a summary not made yet. */
        private ExternalReturns.Summary requested(ExternalReturns.Summary summary, String method) {
            if (summary == ExternalReturns.PENDING_SUMMARY) {
                externalReturns.request(method);
            }
            return summary;
        }

        @Override
        public AVal.Passed externalField(String field) {
            fixpoint.read(EXTERNAL_FIELD, field);
            final AVal.Passed held = externalReturns.field(field);
            if (held == ExternalReturns.PENDING) {
                externalReturns.requestField(field);
            }
            return held;
        }

        @Override
        public void originRead(int site) {
            fixpoint.read(key(Heap.ORIGIN, site));
        }

        @Override
        public Set<Integer> returnedObjects(String method) {
            fixpoint.read(Heap.OBJECTS, method);
            return super.returnedObjects(method);
        }

        @Override
        public AVal elements(int array) {
            fixpoint.read(key(Heap.ARRAY, array));
            return super.elements(array);
        }

        @Override
        public Map<Object, AVal> entries(int map) {
            fixpoint.read(key(Heap.MAP, map));
            return super.entries(map);
        }
    }
}
