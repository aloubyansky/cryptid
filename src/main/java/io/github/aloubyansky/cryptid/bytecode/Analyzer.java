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
import java.util.function.Predicate;

import io.github.aloubyansky.cryptid.program.CalledMethod;
import io.github.aloubyansky.cryptid.program.ClassDeclaration;
import io.github.aloubyansky.cryptid.program.ClassInfo;
import io.github.aloubyansky.cryptid.program.JarCache;
import io.github.aloubyansky.cryptid.program.JarModels;
import io.github.aloubyansky.cryptid.program.MethodFacts;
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
 * intraprocedural interpretation to {@link MethodInterpreter} through {@link MethodEnv} and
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
        /** Heap keys ({@link Heap#ORIGIN}, {@link Heap#MAP}, {@link Heap#ARRAY}) -> units that wrote them. */
        final Map<Long, Set<Integer>> heapWriters = new HashMap<>();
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
            if (current >= 0) {
                final int kind = (int) (key >>> 40);
                if (kind == Heap.ORIGIN || kind == Heap.MAP || kind == Heap.ARRAY) {
                    heapWriters.computeIfAbsent(key, k -> new HashSet<>()).add(current);
                }
            }
            changedAt.put(key, ++version);
            worklist.changed(key);
        }

        /** Records that the interpretation under way read a dependency key. */
        void read(long key) {
            if (reading != null && !reading.containsKey(key)) {
                reading.put(key, changedAt.getOrDefault(key, 0L));
            }
        }
    }

    /** Specializations evaluated for one call at most. */
    static final int MAX_COMBINATIONS = 16;

    /** Interpretations of a method in one {@link #analyze}, at most. */
    private static final int MAX_INTERPRETATIONS = 20;

    private final JarModels models;
    private final Map<String, AVal> fields = new HashMap<>();
    /** The calls whose order {@link CallSite#ordered} answers, or {@code null} for none. */
    private Predicate<CallSite> orderOf;
    /** Whether the guards of calls are recorded, {@link CallSite#guards}. */
    private boolean guards;
    /** What methods of other artifacts return. */
    private ExternalReturns externalReturns = ExternalReturns.NONE;
    /** Constant-bound specialization caches and enum/switch tables, created lazily on first use. */
    private Specializer specializer;
    /** allocation site -> the enum constant its object is, stored into its field by the enum's static initializer */
    private final Map<Integer, StaticField> enumObjects = new HashMap<>();

    /** The objects of the analysis: allocations, what exact methods return, map entries. */
    // a lambda, not this.returns::get: a method reference would read the field now, before it's assigned below
    private final Heap heap = new Heap(m -> returnOf(m), new Heap.Tracker() {
        @Override
        public void read(int kind, int id) {
            if (fixpoint != null) {
                fixpoint.read(key(kind, id));
            }
        }

        @Override
        public void read(int kind, String name) {
            if (fixpoint != null) {
                fixpoint.read(fixpoint.key(kind, name));
            }
        }

        @Override
        public void changed(int kind, int id) {
            if (fixpoint != null) {
                fixpoint.changed(key(kind, id));
            }
        }

        @Override
        public void changed(int kind, String name) {
            if (fixpoint != null) {
                fixpoint.changed(fixpoint.key(kind, name));
            }
        }
    }, site -> this.numbering.owns(site), site -> this.numbering.methodOf(site));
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
     * Configuration, kept out of {@link Fixpoint}: the questions the units are counted for, and who's
     * told when a method other artifacts read is interpreted, or a static field they read settles.
     */
    private Workers workers;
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

    /** Numbers new sites: alone, unless told the program's ({@link #siteIds(SiteIds.Numbering)}). */
    private SiteIds.Numbering numbering = new SiteIds().of(null);
    /** Stable ids for allocation and call sites, by method and element index. */
    private final Map<String, Integer> siteIds = new HashMap<>();
    /** Interpretations again by the last {@link #analyze}, and whether it reached its fixpoint. */
    private int rounds;
    private int cappedCount;
    /** Reusable environment for fixpoint rounds (avoids per-method allocation). */
    private final MethodEnv fixpointEnv = new FixpointEnv();

    /** The methods whose bytecode couldn't be interpreted, as their latest interpretation finds. */
    private final Set<String> failed = new HashSet<>();

    /** Interpretations of methods by {@link #analyze}, each counted. */
    public long interpretations;

    /** Creates an analyzer with an empty {@link JarModels}. */
    public Analyzer() {
        this(new JarModels());
    }

    /**
     * Creates an analyzer over already-parsed class models, indexing their methods' code.
     *
     * @param models the parsed class models
     */
    public Analyzer(JarModels models) {
        this.models = models;
        models.ensureIndexed();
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
     * Returns the parsed class models backing this analyzer.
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
        models.ensureIndexed();
    }

    /**
     * Has the order of calls recorded, for calls a test accepts and called more than once in a
     * method: which may run after which ({@link CallSite#ordered}), for telling alternatives on
     * exclusive branches apart. Off by default, since it walks each such method's control flow.
     *
     * @param calls the calls of interest, e.g. those of specified APIs
     */
    public void recordOrderOf(Predicate<CallSite> calls) {
        this.orderOf = calls;
    }

    /**
     * Has the guards of calls recorded: the {@code String.equals} tests each call is reached
     * through with one result only ({@link CallSite#guards}), for reading registrations made in an
     * {@code if} on a parameter. Off by default, since it walks the control flow of each method
     * with such tests once per test.
     */
    public void recordGuards() {
        this.guards = true;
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
     * The calls all methods make to methods of classes this analyzer hasn't read that return a
     * value.
     *
     * @return the called methods, {@code owner.name+descriptor} as referenced
     */
    public Set<String> externalCalls() {
        return models.externalCalls();
    }

    /**
     * The calls some methods make to methods of classes this analyzer hasn't read that return a
     * value, from the instructions alone.
     *
     * @param methods methods, {@code owner.name+descriptor}, e.g. a {@link #closure}
     * @return the called methods, {@code owner.name+descriptor} as referenced
     */
    public Set<String> externalCalls(Collection<String> methods) {
        return models.externalCalls(methods);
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
        return returned == null ? null : heap.leaving(returned, method, returnedObjects.getOrDefault(method, Set.of()));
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
        final Set<String> types = !recv && Heap.onlyAllocations(returned)
                ? heap.returnedTypes(method)
                : Set.of();
        return new ExternalReturns.Summary(heap.leaving(returned, method, returnedObjects.getOrDefault(method, Set.of())),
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
        return v == null ? null : heap.leaving(v, null, heap.leavingObjects(v, null));
    }

    /**
     * Reads one class file and indexes its methods' code.
     *
     * @param bytes the class file's bytes; one whose class structure can't be parsed is skipped,
     *        while unreadable method code fails here
     */
    public void addClassFile(byte[] bytes) {
        models.addClassFile(bytes);
        models.ensureIndexed();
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
        models.ensureIndexed();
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
     * Returns the declarations of the classes read, with the annotations of interest.
     *
     * @param ofInterest tests an annotation type's binary name; others are left out
     * @param allMethods whether to include every class and method; otherwise only classes and
     *        methods with an annotation of interest, on them or on a parameter
     * @return the declarations, in class order
     */
    public List<ClassDeclaration> declarations(Predicate<String> ofInterest, boolean allMethods) {
        return models.declarations(ofInterest, allMethods);
    }

    /**
     * Returns what every method of every class read calls and instantiates, for the call graph.
     * Read from the instructions, so it doesn't depend on {@link #analyze}.
     *
     * @return the facts of every method, in class then method order
     */
    public List<MethodFacts> graphFacts() {
        return models.graphFacts();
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
     * {@link #ask}, where a method stopped in the analyses of two questions counts twice.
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
            if (workers != null) {
                fixpoint.worklist.workers(workers);
            }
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
        models.ensureIndexed();
        final Fixpoint fp = fixpoint();
        rounds = 0;
        final List<String> keys = new ArrayList<>();
        final List<String> fresh = new ArrayList<>();
        final List<Integer> freshUnits = new ArrayList<>();
        for (ClassModel cm : models.classes()) {
            final String className = cm.thisClass().asInternalName();
            for (MethodModel mm : cm.methods()) {
                final String method = className + "." + mm.methodName().stringValue() + mm.methodType().stringValue();
                if (methods == null || methods.contains(method)) {
                    keys.add(method);
                    final int unit = fp.worklist.unit(method, cm, mm);
                    if (!results.containsKey(method) && !fp.worklist.queued(unit)) {
                        fresh.add(method);
                        freshUnits.add(unit);
                    }
                }
            }
        }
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
     * in the analysis: since {@link #analyze} started, or since {@link #ask} brought questions not
     * asked before, not counting anew for each message, so summaries changing each other across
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
            try {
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
            } finally {
                fp.worklist.finished(unit);
            }
        }
    }

    /**
     * Has the units of an analysis counted for the questions waiting on them.
     *
     * @param workers the questions
     */
    void workers(Workers workers) {
        this.workers = workers;
        if (fixpoint != null) {
            fixpoint.worklist.workers(workers);
        }
    }

    /**
     * Queues methods for questions, with what they depend on not interpreted yet, as
     * {@link #analyze} does without interpreting them: {@link #runQueued} does.
     *
     * @param methods the methods, {@code owner.name+descriptor}
     * @param questions the bits of the questions asking, or {@code null}
     * @return the methods there's nothing to interpret for, e.g. not of the parsed classes
     */
    List<String> ask(Collection<String> methods, long[] questions) {
        models.ensureIndexed();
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
        // The cap counts over the analysis of a question, so counting starts anew here, where
        // questions not asked of this site before arrive (DemandCallIndex.request asks only for
        // bits not requested yet), and not for each batch of messages the site handles. Counting
        // anew per batch let summaries changing each other across artifacts go on without end;
        // counting over the site's life instead (worklist-improvements, 563f5a0) stopped a method
        // read by many questions at its 20th interpretation for good, later questions getting its
        // old summary as final (ExternalOrderTest.manyQuestionsEachGetFinalValue and
        // changesWithoutEndStopAtTheCap).
        startCounting();
        List<String> missing = List.of();
        for (String method : methods) {
            final int unit = fp.worklist.id(method);
            if (unit < 0) {
                if (missing.isEmpty()) {
                    missing = new ArrayList<>();
                }
                missing.add(method);
            } else {
                spread(unit, questions);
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
        // only their classes are looked into: listing a class's methods unpacks it
        final Set<String> owners = new HashSet<>();
        for (String m : closure) {
            owners.add(m.substring(0, m.indexOf('.')));
        }
        final List<MethodResult> interpreted = new ArrayList<>(closure.size());
        int failures = 0;
        int unknownOrigin = 0;
        for (ClassModel cm : models.classes()) {
            final String className = cm.thisClass().asInternalName();
            if (!owners.contains(className)) {
                continue;
            }
            for (MethodModel mm : cm.methods()) {
                final String method = className + "." + mm.methodName().stringValue() + mm.methodType().stringValue();
                final MethodResult r = closure.contains(method) ? results.get(method) : null;
                if (r != null) {
                    interpreted.add(r);
                    failures += failed.contains(method) ? 1 : 0;
                    unknownOrigin += heap.unknownOriginReads(method);
                }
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
     * Has a listener told when a static field other artifacts read is written or all its writers
     * have been interpreted.
     *
     * @param listener takes the field, {@code owner.name}
     */
    void onExportedField(Consumer<String> listener) {
        onExportedField = listener;
    }

    /**
     * Queues a static field's writers for questions, as {@link #ask} does for methods.
     *
     * @param field the field, {@code owner.name}
     * @param questions the bits of the questions asking, or {@code null}
     * @return {@code true} if the field has no writers in this artifact
     */
    boolean askField(String field, long[] questions) {
        models.ensureIndexed();
        final List<String> writers = models.fieldWriters(field);
        if (writers.isEmpty()) {
            return true;
        }
        ask(writers, questions);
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
        models.ensureIndexed();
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
     * The questions depending on a static field, as the union of its writers' question bits.
     *
     * @param field the field, {@code owner.name}
     * @return the bits, or {@code null} if none
     */
    long[] questionsOfField(String field) {
        long[] merged = null;
        for (String w : models.fieldWriters(field)) {
            final long[] b = questionsOf(w);
            if (b == null) {
                continue;
            }
            if (merged == null) {
                merged = b.clone();
            } else {
                if (b.length > merged.length) {
                    merged = Arrays.copyOf(merged, b.length);
                }
                for (int i = 0; i < b.length; i++) {
                    merged[i] |= b[i];
                }
            }
        }
        return merged;
    }

    /**
     * The questions depending on a method, as bits.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @return the bits, or {@code null} if none: not to be changed
     */
    long[] questionsOf(String method) {
        if (fixpoint == null) {
            return null;
        }
        final int unit = fixpoint.worklist.id(method);
        return unit < 0 ? null : fixpoint.worklist.bits(unit);
    }

    /** The unit of a method of the parsed classes, numbered on first use, or -1 if there's none. */
    private int unitOf(String method) {
        final int unit = fixpoint().worklist.id(method);
        return unit >= 0 ? unit : newUnit(method);
    }

    /**
     * Adds questions to a unit and to what it depends on, transitively: the methods it depends on
     * from the instructions, those its latest interpretation read summaries, returned objects or
     * heap entries from, and the methods of other artifacts it read the summaries of. A unit having
     * the questions already isn't followed further.
     */
    private void spread(int start, long[] questions) {
        final Fixpoint fp = fixpoint();
        final long[] first = questions == null ? null : fp.worklist.spread(start, questions);
        if (first == null) {
            return;
        }
        final List<Integer> units = new ArrayList<>();
        final List<long[]> bits = new ArrayList<>();
        units.add(start);
        bits.add(first);
        while (!units.isEmpty()) {
            final int unit = units.remove(units.size() - 1);
            final long[] b = bits.remove(bits.size() - 1);
            final String method = fp.worklist.method(unit);
            models.dependencies(method, dep -> {
                final int d = unitOf(dep);
                final long[] f = d < 0 ? null : fp.worklist.spread(d, b);
                if (f != null) {
                    units.add(d);
                    bits.add(f);
                }
            });
            final long[] reads = fp.readsByMethod.get(method);
            if (reads == null) {
                continue;
            }
            for (long r : reads) {
                final int kind = (int) (r >>> 40);
                if (kind == RETURN || kind == RETURNS_RECEIVER || kind == Heap.OBJECTS) {
                    final int d = unitOf(fp.nameList.get((int) r));
                    final long[] f = d < 0 ? null : fp.worklist.spread(d, b);
                    if (f != null) {
                        units.add(d);
                        bits.add(f);
                    }
                } else if (kind == Heap.ORIGIN || kind == Heap.MAP || kind == Heap.ARRAY) {
                    final Set<Integer> writers = fp.heapWriters.get(r);
                    if (writers != null) {
                        for (int d : writers) {
                            final long[] f = fp.worklist.spread(d, b);
                            if (f != null) {
                                units.add(d);
                                bits.add(f);
                            }
                        }
                    }
                } else if (kind == EXTERNAL) {
                    externalReturns.request(fp.nameList.get((int) r), b);
                } else if (kind == EXTERNAL_FIELD) {
                    externalReturns.requestField(fp.nameList.get((int) r), b);
                }
            }
        }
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
        heap.forget(method);
        failed.remove(method);
        final List<CallSite> calls = new ArrayList<>();
        // a method without code returns what code outside the analysis gives
        AVal returned = AVal.unknown(AVal.Unknown.of(AVal.Cause.CALL, method, method, -1));
        interpretations++;
        final long[] reads;
        final long[] beforeReads;
        try {
            if (mm.code().isPresent()) {
                try {
                    final MethodInterpreter.Interpretation in = MethodInterpreter.interpret(
                            fixpointEnv, method, source, mm, mm.code().get(), null);
                    calls.addAll(in.calls());
                    returned = in.returned();
                } catch (RuntimeException e) {
                    failed.add(method);
                    returned = AVal.unknown(AVal.Unknown.of(AVal.Cause.LIMIT, "failed", method, -1));
                }
            }
            heap.commit();
            if (returned != AVal.PENDING && (models.isExact(method) || models.isDispatchable(method))) {
                // Must be here: what it reads makes the method interpreted, and its summary published, again
                // when the objects change, e.g. a method it returns the result of returns another; and after
                // the commit, or what the method recorded itself would count as such a change.
                returnedObjects.put(method, heap.leavingObjects(returned, method));
            }
            for (String field : storedStatics) {
                heap.leavingObjects(fields.get(field), null);
            }
            storedStatics.clear();
            if (read.isEmpty()) {
                reads = NO_READS;
            } else {
                reads = new long[read.size()];
                int i = 0;
                for (long k : read.keySet()) {
                    reads[i++] = k;
                }
                Arrays.sort(reads);
            }
            beforeReads = fp.readsByMethod.put(method, reads);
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
        fp.worklist.reads(unit, beforeReads == null ? NO_READS : beforeReads, reads);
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
    private boolean pending(String method) {
        final Fixpoint fp = fixpoint;
        if (fp == null || fp.reading == null || heap.frozen > 0) {
            return false;
        }
        final int unit = unitOf(method);
        if (unit < 0) {
            return false;
        }
        // the questions depending on the reader depend on what it reads, e.g. a target found by
        // the receiver's class
        if (unit != fp.current) {
            spread(unit, fp.worklist.bits(fp.current));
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
        for (int m : heap.allocationsOf(map)) {
            for (Map.Entry<Object, AVal> e : heap.entries(m).entrySet()) {
                final List<Integer> stored = heap.allocationsOf(e.getValue());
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
        // a question, not the caller's interpretation: what it reads isn't counted as the caller's
        // reads of unknown origin, or the count would depend on what's asked of the artifact and when
        heap.frozen++;
        try {
            return heap.onCall(v, call.receiver(), call.args(), call.signature(), caller, caller + "#" + call.id()).stored();
        } finally {
            heap.frozen--;
        }
    }

    /**
     * What a lookup by a method's parameters may return where no call says what they are.
     *
     * @param key the lookup's pending key, of this analysis
     * @return the objects the map holds, ascending
     */
    synchronized List<AVal.Ref> rows(AVal.PendingKey key) {
        return heap.rows(key);
    }

    /**
     * The constants a value is, if only those: its constants, or the enum constants its objects
     * are, named by their fields; {@code null} otherwise.
     *
     * @param v the value
     * @return the constants, or {@code null}
     */
    public Set<Object> constantsOf(AVal v) {
        final Set<Object> c = exactConsts(v);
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
        final MethodInterpreter.Interpretation in = specializer().interpret(method, bound, null, null);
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
        final MethodInterpreter.Interpretation in = specializer().interpret(method, null, storedIn, bound);
        return in == null ? null : in.calls();
    }

    /**
     * What a method returns interpreted with constants for some of its parameters.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @param bound per parameter index, the constant it's given, or {@code null}
     * @return what it returns, or {@code null} if it can't be interpreted
     */
    public AVal.Passed specializedReturn(String method, Object[] bound) {
        final MethodInterpreter.Interpretation in = specializer().interpret(method, bound, null, null);
        return in == null ? null : heap.leaving(in.returned(), method, Set.of());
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

    /** A value's constants if it's only those, else {@code null}. */
    static Set<Object> exactConsts(AVal v) {
        return v.completeness() == AVal.Completeness.EXACT && v.params() == 0 && v.stored().isEmpty() && !v.consts().isEmpty()
                ? v.consts()
                : null;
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

    private AVal fieldValue(String key) {
        if (fixpoint != null) {
            fixpoint.read(fixpoint.key(FIELD, key));
        }
        final AVal v = fields.get(key);
        // nothing stored yet by writers not interpreted yet: nothing yet, rather than open
        return v == null && writersPending(key) ? AVal.PENDING : v;
    }

    /** Whether some of a field's writers in this JAR aren't interpreted yet, queuing them. */
    private boolean writersPending(String key) {
        final Fixpoint fp = fixpoint;
        if (fp == null || fp.reading == null || heap.frozen > 0) {
            return false;
        }
        boolean any = false;
        for (String writer : models.fieldWriters(key)) {
            if (pending(writer)) {
                any = true;
                fp.awaitedWriters.computeIfAbsent(writer, k -> new HashSet<>()).add(key);
            }
        }
        return any;
    }

    private AVal returnOf(String method) {
        if (fixpoint != null) {
            fixpoint.read(fixpoint.key(RETURN, method));
        }
        final AVal returned = returns.get(method);
        // a method returning a summary that isn't interpreted yet: nothing yet, rather than open
        final boolean pending = fixpoint != null && (models.isExact(method) || models.isDispatchable(method))
                && (pending(method) || fixpoint.pendingReturns.contains(method));
        return returned == null && pending ? AVal.PENDING : returned;
    }

    private boolean returnsReceiverRead(String method) {
        if (fixpoint != null) {
            fixpoint.read(fixpoint.key(RETURNS_RECEIVER, method));
        }
        // String and int methods can't return their receiver (a parsed class isn't java/lang/String)
        if (!method.endsWith(")Ljava/lang/String;") && !method.endsWith(")I")
                && (models.isExact(method) || models.isDispatchable(method))) {
            pending(method);
        }
        return returnsReceiver.contains(method);
    }

    private int siteId(String method, int index) {
        return siteIds.computeIfAbsent(method + "#" + index, k -> numbering.next(method));
    }

    private void putField(String key, AVal stored, String method) {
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
        final AVal v = MethodInterpreter.asStored(stored, method);
        final AVal prev = fields.get(key);
        final AVal merged = prev == null ? v : prev.merge(v);
        if (prev == null || merged != prev) {
            fields.put(key, merged);
            if (fixpoint != null) {
                fixpoint.changed(fixpoint.key(FIELD, key));
            }
        }
    }

    private void putStatic(String field, AVal stored, String method) {
        putField(field, stored, method);
        if (stored.hasCreated()) {
            storedStatics.add(field);
        }
    }

    private void putReturn(String method, AVal returned) {
        heap.returned(method, returned);
        final AVal v = new AVal(returned.consts(), returned.completeness(), returned.params(), returned.stored(), Set.of(),
                returned.selectors(), returned.causes());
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

        /** Interprets {@code method} once with constant bindings over the frozen fixpoint state, cached. */
        MethodInterpreter.Interpretation interpret(String method, Object[] bound, String storedIn, Object[] storedBound) {
            final String key = method + Arrays.toString(bound)
                    + (storedIn == null ? "" : storedIn + Arrays.toString(storedBound));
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
                final MethodEnv env = new SpecializingEnv(storedIn, storedBound);
                heap.frozen++;
                try {
                    in = MethodInterpreter.interpret(env, method, JarModels.sourceFile(cm, owner), mm, mm.code().get(), bound);
                } catch (RuntimeException e) {
                    in = null;
                } finally {
                    heap.frozen--;
                }
            }
            inProgress.remove(key);
            cache.put(key, in);
            return in;
        }
    }

    /** Mutable {@link MethodEnv} used during fixpoint rounds. */
    private final class FixpointEnv implements MethodEnv {

        @Override
        public JarModels models() {
            return models;
        }

        @Override
        public Heap heap() {
            return heap;
        }

        @Override
        public ExternalReturns externalReturns() {
            return externalReturns;
        }

        @Override
        public ExternalReturns.Summary externalReturned(String callee) {
            final Fixpoint fp = fixpoint();
            fp.read(fp.key(EXTERNAL, callee));
            return externalReturns.returned(callee, fp.current < 0 ? null : fp.worklist.bits(fp.current));
        }

        @Override
        public ExternalReturns.Summary externalDispatched(String target) {
            final Fixpoint fp = fixpoint();
            fp.read(fp.key(EXTERNAL, target));
            return externalReturns.dispatched(target, fp.current < 0 ? null : fp.worklist.bits(fp.current));
        }

        @Override
        public AVal.Passed externalField(String fieldKey) {
            final Fixpoint fp = fixpoint();
            fp.read(fp.key(EXTERNAL_FIELD, fieldKey));
            return externalReturns.field(fieldKey, fp.current < 0 ? null : fp.worklist.bits(fp.current));
        }

        @Override
        public int siteId(String method, int index) {
            return Analyzer.this.siteId(method, index);
        }

        @Override
        public AVal fieldValue(String fieldKey) {
            return Analyzer.this.fieldValue(fieldKey);
        }

        @Override
        public void putField(String fieldKey, AVal stored, String method) {
            Analyzer.this.putField(fieldKey, stored, method);
        }

        @Override
        public void putStatic(String fieldKey, AVal stored, String method) {
            Analyzer.this.putStatic(fieldKey, stored, method);
        }

        @Override
        public AVal returnOf(String method) {
            return Analyzer.this.returnOf(method);
        }

        @Override
        public boolean returnsReceiver(String method) {
            return Analyzer.this.returnsReceiverRead(method);
        }

        @Override
        public StaticField enumObject(int allocationSite) {
            return enumObjects.get(allocationSite);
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
        public boolean isSpecializing() {
            return false;
        }

        @Override
        public AVal bindStored(AVal value) {
            return value;
        }

        @Override
        public AVal evaluatedReturn(String target, long selectors, AVal[] args) {
            return null;
        }

        @Override
        public AVal evaluatedExternalReturn(String callee, long selectors, AVal[] args) {
            return null;
        }

        @Override
        public Predicate<CallSite> orderOf() {
            return orderOf;
        }

        @Override
        public boolean recordGuards() {
            return guards;
        }
    }

    /** Read-only {@link MethodEnv} used for constant-bound specializations. */
    private final class SpecializingEnv implements MethodEnv {

        private final String storedIn;
        private final Object[] storedBound;

        SpecializingEnv(String storedIn, Object[] storedBound) {
            this.storedIn = storedIn;
            this.storedBound = storedBound;
        }

        @Override
        public JarModels models() {
            return models;
        }

        @Override
        public Heap heap() {
            return heap;
        }

        @Override
        public ExternalReturns externalReturns() {
            return externalReturns;
        }

        @Override
        public ExternalReturns.Summary externalReturned(String callee) {
            // read with what the analysis found: a summary not made yet isn't waited for
            final ExternalReturns.Summary s = externalReturns.returned(callee, null);
            return s == ExternalReturns.PENDING_SUMMARY ? null : s;
        }

        @Override
        public ExternalReturns.Summary externalDispatched(String target) {
            final ExternalReturns.Summary s = externalReturns.dispatched(target, null);
            return s == ExternalReturns.PENDING_SUMMARY ? null : s;
        }

        @Override
        public AVal.Passed externalField(String fieldKey) {
            final AVal.Passed p = externalReturns.field(fieldKey, null);
            return p == ExternalReturns.PENDING ? null : p;
        }

        @Override
        public int siteId(String method, int index) {
            return Analyzer.this.siteId(method, index);
        }

        @Override
        public AVal fieldValue(String fieldKey) {
            return fields.get(fieldKey);
        }

        @Override
        public void putField(String fieldKey, AVal stored, String method) {
            // read-only: what holds only for some constants isn't a field's value
        }

        @Override
        public void putStatic(String fieldKey, AVal stored, String method) {
            // read-only, as putField
        }

        @Override
        public AVal returnOf(String method) {
            return returns.get(method);
        }

        @Override
        public boolean returnsReceiver(String method) {
            return returnsReceiver.contains(method);
        }

        @Override
        public StaticField enumObject(int allocationSite) {
            return enumObjects.get(allocationSite);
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
        public boolean isSpecializing() {
            return true;
        }

        @Override
        public AVal bindStored(AVal v) {
            if (storedIn == null || v.stored().isEmpty()) {
                return v;
            }
            Set<Object> consts = null;
            final List<AVal.StoredParam> rest = new ArrayList<>();
            for (AVal.StoredParam sp : v.stored()) {
                final Object c = sp.method().equals(storedIn) && sp.index() < storedBound.length
                        ? storedBound[sp.index()]
                        : null;
                if (c == null) {
                    rest.add(sp);
                } else {
                    if (consts == null) {
                        consts = new HashSet<>(v.consts());
                    }
                    consts.add(c);
                }
            }
            return consts == null ? v
                    : new AVal(OrderedSet.copyOf(consts, AVal.ORDER), v.completeness(), v.params(), AVal.ordered(rest),
                            v.objects(), v.selectors(), v.causes());
        }

        @Override
        public AVal evaluatedReturn(String target, long selectors, AVal[] args) {
            final List<Object[]> combinations = combinations(args, selectors);
            if (combinations == null) {
                return null;
            }
            AVal result = AVal.NONE;
            for (Object[] bound : combinations) {
                final MethodInterpreter.Interpretation in = specializer().interpret(target, bound, storedIn, storedBound);
                if (in == null) {
                    return null;
                }
                result = result.merge(in.returned());
            }
            return result;
        }

        @Override
        public AVal evaluatedExternalReturn(String callee, long selectors, AVal[] args) {
            final List<Object[]> combinations = combinations(args, selectors);
            if (combinations == null) {
                return null;
            }
            AVal result = AVal.NONE;
            for (Object[] bound : combinations) {
                final AVal.Passed p = externalReturns.evaluated(callee, bound);
                if (p == null) {
                    return null;
                }
                result = result.merge(AVal.of(p));
            }
            return result;
        }

        @Override
        public Predicate<CallSite> orderOf() {
            return orderOf;
        }

        @Override
        public boolean recordGuards() {
            return guards;
        }
    }
}
