package io.github.aloubyansky.cryptid.bytecode;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.function.Predicate;

import io.github.aloubyansky.cryptid.Limit;
import io.github.aloubyansky.cryptid.Limits;
import io.github.aloubyansky.cryptid.program.CalledMethod;
import io.github.aloubyansky.cryptid.program.Calls;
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
 * Interprets methods until what they give no longer changes: what's known is what the methods'
 * latest interpretations say. {@link MethodInterpreter} interprets one, reading what's known so far
 * ({@link Reads}); what it finds replaces what the method gave before ({@link Heap}), and what read any
 * of that is interpreted again.
 *
 * <p>
 * A method is interpreted when it's asked for, or when one being interpreted reads what it returns
 * or a field it stores into, and nothing ahead. Until it is, what it gives is nothing yet
 * ({@link AVal#PENDING}), never a guess. So which method is interpreted first makes no difference to
 * what's found.
 *
 * <p>
 * Field values are flow-insensitive: a field holds the union of all values stored into it anywhere. A
 * field read on objects of known allocation sites keeps which objects it was read from: the parameters
 * stored into the field are tagged with those sites ({@link AVal.StoredParam#objects}), so that they
 * resolve through the calls that created and set up those objects, not through every caller of the
 * storing method. A read on objects that only calls to opaque methods return, e.g. a {@code Map.get},
 * gives nothing, and is counted ({@link MethodResult.Closure#unknownOriginReads}). Reads on other
 * receivers, e.g. a parameter, get the field's value over all objects.
 *
 * <p>
 * What a method returns reaches its call sites the same way, where the call can only run that method.
 * A method returning its parameter returns the caller's argument.
 */
public final class Analyzer {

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
        /** Units stopped at {@link Limit#INTERPRETATIONS_PER_METHOD}. */
        final Set<Integer> capped = new HashSet<>();
        /** Counts changes to what interpretations read. */
        long version;
        /** Key -> version it last changed at. */
        final Map<Long, Long> changedAt = new HashMap<>();
        /** Names of fields and methods, numbered for {@link #key}. */
        final Map<String, Integer> names = new HashMap<>();
        /** The names by their ids in {@link #names}. */
        final List<String> nameList = new ArrayList<>();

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

    /**
     * Interpretations after which what a method gives adds to what it gave, so that methods changing
     * each other's results back and forth come to an end. No setting: the analysis wouldn't end.
     */
    private static final int KEEPS_AFTER = 12;

    private final JarModels models;
    private final LimitMeter limits;
    private final SiteIds sites = new SiteIds();
    private final Deferred deferred;
    /** What's recorded of calls besides what they're given. */
    private MethodInterpreter.Recorded recorded = MethodInterpreter.Recorded.NOTHING;
    /** Constant-bound specialization caches and enum/switch tables, created lazily on first use. */
    private Specializer specializer;
    /** allocation site -> the enum constant its object is, stored into its field by the enum's static initializer */
    private final Map<Integer, StaticField> enumObjects = new HashMap<>();

    /** The objects of the analysis: allocations, what exact methods return, map entries. */
    private final Heap heap;

    /** Has what read something be interpreted again. */
    private final Heap.Changes changes = new Heap.Changes() {
        @Override
        public void changed(int kind, int id) {
            fixpoint.changed(key(kind, id));
        }

        @Override
        public void changed(int kind, String name) {
            fixpoint.changed(fixpoint.key(kind, name));
        }
    };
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
    /** Methods returning their receiver, as interpreted, e.g. a builder's setters. */
    private final Set<String> returnsReceiver = new HashSet<>();
    /** Per method, its latest settled interpretation result. */
    private final Map<String, MethodResult> results = new HashMap<>();
    /**
     * Fixpoint-only state (worklist, read-dependency tables, version maps),
     * created lazily when settling begins.
     */
    private Fixpoint fixpoint;
    /** Kinds of what interpretations read, besides the heap's ({@link Heap#FIELD}, {@link Heap#ORIGIN} and on). */
    private static final int RETURN = 2;
    private static final int RETURNS_RECEIVER = 3;
    /** What a field holds in which object. */
    private static final int HELD = 8;

    /** Interpretations again by the last {@link #analyze}, and whether it reached its fixpoint. */
    private int rounds;
    private int cappedCount;
    /** Method -> how many of its instructions read a field of objects of unknown origin, if any do. */
    private final Map<String, Integer> unknownOriginReads = new HashMap<>();
    /** method -> the objects it's given whose fields it reads, see {@link MethodInterpreter.Interpretation#fieldsOf} */
    private final Map<String, MethodInterpreter.GivenOnes> fieldsOf = new HashMap<>();

    /** The methods whose bytecode couldn't be interpreted, as their latest interpretation finds. */
    private final Set<String> failed = new HashSet<>();

    /** Fields all that may store into is interpreted. */
    private final Set<String> written = new HashSet<>();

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
        this(models, Deferred.NONE, new LimitMeter(Limits.defaults()));
    }

    /**
     * Creates an analyzer over the classes of a program.
     *
     * @param models the classes, not used by another analyzer
     * @param deferred tells what can't be told while interpreting
     * @param limits the analysis's limits
     */
    Analyzer(JarModels models, Deferred deferred, LimitMeter limits) {
        this.models = models;
        this.deferred = deferred;
        this.limits = limits;
        this.heap = new Heap(changes, sites::methodOf, limits);
    }

    /** The analysis's limits, and which were reached. */
    LimitMeter limits() {
        return limits;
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
     * What a method a call runs exactly returns, as its latest interpretation left it, without the
     * objects.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @return the value, or {@code null} if no call runs it exactly or it wasn't interpreted
     */
    AVal returned(String method) {
        return models.isExact(method) ? returns.get(method) : null;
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
     * method was interpreted once.
     *
     * @return the interpretations again
     */
    public int rounds() {
        return rounds;
    }

    /**
     * How many times methods were stopped at the cap of {@link Limit#INTERPRETATIONS_PER_METHOD}
     * interpretations: in the last {@link #analyze}, or over the life of an analyzer
     * driven by {@link #ask}, where a method stopped in two rounds counts twice.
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
        models.methods(null, method -> {
            if (methods == null || methods.contains(method)) {
                keys.add(method);
                if (!results.containsKey(method)) {
                    fp.worklist.addLast(unitOf(method));
                }
            }
        });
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
     * Starts an analysis: each unit interpreted {@link Limit#INTERPRETATIONS_PER_METHOD} times at most from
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
     * Interprets the queued units until none is, each {@link Limit#INTERPRETATIONS_PER_METHOD} times at most
     * since {@link #analyze} or {@link #ask}: a unit is queued again when something its latest
     * interpretation read changes, a unit read before it's interpreted is queued first.
     */
    void runQueued() {
        final Fixpoint fp = fixpoint();
        for (int unit = fp.worklist.poll(); unit >= 0; unit = fp.worklist.poll()) {
            final int times = fp.worklist.count(unit);
            if (times > limits.of(Limit.INTERPRETATIONS_PER_METHOD)) {
                if (fp.capped.add(unit)) {
                    limits.reached(Limit.INTERPRETATIONS_PER_METHOD, times, fp.worklist.method(unit));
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
     * Queues methods not interpreted yet, without interpreting them: {@link #runQueued} does.
     *
     * @param methods the methods, {@code owner.name+descriptor}; those of no class here are left out
     */
    void ask(Collection<String> methods) {
        final Fixpoint fp = fixpoint();
        for (String method : methods) {
            final int unit = results.containsKey(method) ? -1 : unitOf(method);
            if (unit >= 0) {
                fp.worklist.addLast(unit);
            }
        }
        // Counting for the cap starts anew here, once per round, and not over the analyzer's life: that
        // stopped a method read in many rounds at its 20th interpretation for good, later rounds getting
        // its old result as final (WorklistTest.manyRoundsEachGetFinalValue).
        startCounting();
    }

    /** The method a site is in, {@code owner.name+descriptor}; for any thread. */
    String methodOf(int site) {
        return sites.methodOf(site);
    }

    /** The number of methods interpreted. */
    int interpreted() {
        return results.size();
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
     * @param models the classes those asked for may be in
     * @return the interpretations, in the order of the classes, and what's counted of them
     */
    MethodResult.Closure closureResults(Collection<String> methods, JarModels models) {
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
        return new MethodResult.Closure(interpreted, closure, failures, unknownOrigin);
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
        if (returned.mayBeThis() ? returnsReceiver.add(method) : !keepsBefore() && returnsReceiver.remove(method)) {
            fp.changed(fp.key(RETURNS_RECEIVER, method));
        }
        // fields read as nothing yet, waiting for it, that it stored nothing into: read again
        final Set<String> awaited = fp.awaitedWriters.remove(method);
        if (awaited != null) {
            for (String field : awaited) {
                if (heap.field(field) == null) {
                    fp.changed(fp.key(Heap.FIELD, field));
                }
            }
        }
        fp.current = -1;
        fp.worklist.reads(unit, readBefore == null ? NO_READS : readBefore, readKeys);
        // what it read and changed after reading it, itself included, makes it stale at once
        for (Map.Entry<Long, Long> e : read.entrySet()) {
            if (fp.changedAt.getOrDefault(e.getKey(), 0L) > e.getValue()) {
                fp.worklist.addLast(unit);
                break;
            }
        }
    }

    private static final long[] NO_READS = {};

    /**
     * Whether a method read during an interpretation hasn't been interpreted yet, queuing it to be
     * interpreted next: what it gives counts as nothing yet, and its reader is queued again once it's
     * interpreted, through what it read.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @return {@code true} if it's queued, or is the method being interpreted
     */
    private boolean awaited(String method) {
        final Fixpoint fp = fixpoint;
        if (results.containsKey(method)) {
            return false;
        }
        final int unit = unitOf(method);
        if (unit < 0) {
            return false;
        }
        if (unit != fp.current && !fp.worklist.queued(unit)) {
            fp.worklist.addFirst(unit);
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
     * @param calls which calls may run a method
     * @return key -> field -> the constants the objects stored under the key hold in it, keys in
     *         their string order; empty if the map has no entry with a constant key
     */
    public Map<Object, Map<String, Set<Object>>> readRegistry(String mapField, List<String> valueFields, Calls calls) {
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
        keepLatest();
        analyze(closure(roots));
        final ProgramHeap held = new ProgramHeap(limits);
        final StoresAtCalls stores = new StoresAtCalls(held, calls, null, null, m -> true);
        stores.add(objects, takeLatest());
        stores.settle();
        final Map<Object, Map<String, Set<Object>>> registry = new TreeMap<>(Comparator.comparing(String::valueOf));
        final AVal map = heap.field(mapField);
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
                    for (int o : stored) {
                        held.held(o, field).values().forEach(v -> consts.addAll(v.consts()));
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
     * The call sites of a method interpreted with what it's given, without mutating fields, the
     * heap, or return summaries.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @param given what it's given
     * @param reached receives the limits that made it less precise
     * @return its call sites, each with its {@link CallSite#index}, or {@code null} if it can't be
     *         interpreted
     */
    synchronized List<CallSite> callsGiven(String method, MethodInput given, Set<Limit> reached) {
        final MethodInterpreter.Interpretation in = specializer().noting(reached, s -> s.interpret(method, given));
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
     * #callsGiven(String, MethodInput, Set)} does with constants.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @param given the objects
     * @param reached receives the limits that made it less precise
     * @return its call sites, or {@code null} if it can't be interpreted
     */
    synchronized List<CallSite> callsGiven(String method, GivenObjects given, Set<Limit> reached) {
        final MethodInterpreter.Interpretation in = specializer().noting(reached, s -> s.interpret(method, given));
        return in == null ? null : in.calls();
    }

    /**
     * The constants arguments give the parameters of a mask, each combination once, or {@code null}
     * if none is bound or there are more than {@link Limit#COMBINATIONS_PER_CALL}.
     *
     * @param args the arguments, by parameter index
     * @param mask the parameters to bind
     * @param method the method called, or calling, to note the limit for
     * @param reached receives the limit if there are more
     * @return the combinations, or {@code null}
     */
    List<List<Object>> combinations(AVal[] args, long mask, String method, Set<Limit> reached) {
        List<List<Object>> result = new ArrayList<>();
        result.add(Arrays.asList(new Object[args.length]));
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
            if (result.size() * consts.size() > limits.of(Limit.COMBINATIONS_PER_CALL)) {
                limits.reached(Limit.COMBINATIONS_PER_CALL, result.size() * consts.size(), method);
                reached.add(Limit.COMBINATIONS_PER_CALL);
                return null;
            }
            final List<List<Object>> next = new ArrayList<>(result.size() * consts.size());
            for (List<Object> r : result) {
                for (Object c : consts) {
                    final List<Object> b = new ArrayList<>(r);
                    b.set(p, c);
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
        return sites.keys();
    }

    // ---- fixpoint state and dependency tracking ----

    private static long key(int kind, int id) {
        return (long) kind << 40 | (id & 0xFFFFFFFFL);
    }

    /** Queues what may store into a field that isn't interpreted yet; whether some isn't. */
    private boolean awaitsWriters(String field) {
        if (written.contains(field)) {
            return false;
        }
        final boolean[] any = { false };
        models.storing(field, m -> {
            if (awaited(m)) {
                any[0] = true;
                fixpoint.awaitedWriters.computeIfAbsent(m, k -> new HashSet<>()).add(field);
            }
        });
        if (!any[0]) {
            written.add(field);
        }
        return any[0];
    }

    /**
     * Applies what a method stores. If it read what this changes, it's interpreted again, as any
     * other reader is.
     */
    private void apply(MethodInterpreter.Interpretation in, String method) {
        if (latest != null) {
            latest.put(method, in);
        }
        final Map<Heap.Target, AVal> now = new HashMap<>();
        for (Store store : in.stores()) {
            if (store instanceof Store.ToField f) {
                putField(now, f.field(), f.value(), method, isItself(f.object()));
            } else if (store instanceof Store.ToStatic s) {
                putField(now, s.field(), s.value(), method, false);
            } else if (store instanceof Store.ToArray a) {
                final AVal v = a.value().storedBy(method, false, limits);
                for (int array : published.arraysIn(a.array())) {
                    if (method.equals(heap.methodOf(array))) {
                        now.merge(new Heap.Elements(array), v, (x, y) -> x.merge(y, limits));
                    } else {
                        now.put(new Heap.Leak(array), AVal.NONE);
                    }
                }
            } else if (store instanceof Store.ToMap m && m.value().hasCreated()) {
                final AVal v = m.value().createdObjects();
                for (int map : published.allocationsOf(m.map())) {
                    if (m.key().consts().isEmpty() || m.key().anyConst()) {
                        now.merge(new Heap.Entry(map, null), v, (x, y) -> x.merge(y, limits));
                    } else {
                        for (Object k : m.key().consts()) {
                            now.merge(new Heap.Entry(map, k), v, (x, y) -> x.merge(y, limits));
                        }
                    }
                }
            }
        }
        for (int array : in.leaving()) {
            now.put(new Heap.Leak(array), AVal.NONE);
        }
        heap.store(method, now, keepsBefore());
    }

    /** Whether the method being interpreted was so often that what it gave before stays, for an end. */
    private boolean keepsBefore() {
        return fixpoint.worklist.counted(fixpoint.current) > KEEPS_AFTER;
    }

    /** Whether an object is the method's receiver and nothing else. */
    private static boolean isItself(AVal object) {
        return object.mayBeThis() && !object.hasCreated() && object.params() == 0 && object.stored().isEmpty();
    }

    private void putField(Map<Heap.Target, AVal> now, String key, AVal stored, String method, boolean intoItself) {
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
        now.merge(new Heap.Field(key), stored.storedBy(method, intoItself, limits), (x, y) -> x.merge(y, limits));
    }

    private void putReturn(String method, AVal returned) {
        heap.returned(method, returned, keepsBefore());
        final AVal v = new AVal(returned.consts(), returned.completeness(), returned.params(), returned.stored(), Set.of(),
                returned.selectors(), returned.causes(), returned.split());
        final AVal prev = returns.get(method);
        final AVal merged = prev == null || !keepsBefore() ? v : prev.merge(v, limits);
        if (prev == null || !merged.equals(prev)) {
            returns.put(method, merged);
            fixpoint.changed(fixpoint.key(RETURN, method));
        }
    }

    /**
     * Lazy constant-bound specialization cache and enum/switch lookup tables, allocated only when
     * specialization or enum-ordinal inspection is requested.
     */
    private final class Specializer {
        /** A method, and what it's interpreted for: a {@link MethodInput}, or {@link GivenObjects#key}. */
        private record Input(String method, Object given) {
        }

        /** An interpretation, and the limits that made it, or what it's made from, less precise. */
        private record Kept(MethodInterpreter.Interpretation in, Set<Limit> limits) {
        }

        /** The limits the interpretation under way reached so far. */
        private Set<Limit> reached = EnumSet.noneOf(Limit.class);

        /** method and constants bound -> its interpretation specialized on them, {@code null} if it can't be */
        private final Map<Input, Kept> cache = new HashMap<>();
        /** keys being specialized on the call stack, to break cycles without storing a partial result */
        private final Set<Input> inProgress = new HashSet<>();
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

        /** Interprets what a question asks for, adding the limits that made it less precise to some. */
        MethodInterpreter.Interpretation noting(Set<Limit> limits,
                Function<Specializer, MethodInterpreter.Interpretation> question) {
            reached = limits;
            try {
                return question.apply(this);
            } finally {
                reached = EnumSet.noneOf(Limit.class);
            }
        }

        /** Interprets a method with a caller's constants over what the fixpoint found, once for the same ones. */
        MethodInterpreter.Interpretation interpret(String method, MethodInput given) {
            return interpret(method, given, settled, given, null);
        }

        /** Interprets a method for the objects given over what the fixpoint found, once for the same ones. */
        MethodInterpreter.Interpretation interpret(String method, GivenObjects given) {
            return interpret(method, given.key(), questionReads, null, given);
        }

        private MethodInterpreter.Interpretation interpret(String method, Object input, Reads reads, MethodInput given,
                GivenObjects classes) {
            final Input key = new Input(method, input);
            final Kept known = cache.get(key);
            if (known != null) {
                reached.addAll(known.limits());
                return known.in();
            }
            if (!inProgress.add(key)) {
                // a cycle: its value over all paths
                return null;
            }
            final Set<Limit> outer = reached;
            reached = EnumSet.noneOf(Limit.class);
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
            final Set<Limit> own = reached;
            reached = outer;
            reached.addAll(own);
            // found without a method that isn't interpreted yet: it's asked again
            if (classes == null || !deferred.open()) {
                cache.put(key, new Kept(in, own));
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
        public LimitMeter limits() {
            return limits;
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
            return sites.id(method, index);
        }

        @Override
        public String methodOf(int site) {
            return sites.methodOf(site);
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
            return heap.field(field);
        }

        /** Not known by now, it isn't waited for: any object's. */
        @Override
        public AVal held(String method, String field, Collection<Integer> objects, AVal value) {
            final AVal held = deferred.held(method, field, objects, value);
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

        @Override
        public AVal evaluated(String target, long selectors, AVal[] args, MethodInput given) {
            final List<List<Object>> combinations = combinations(args, selectors, target, specializer().reached);
            if (combinations == null) {
                return null;
            }
            AVal result = AVal.NONE;
            for (List<Object> bound : combinations) {
                final MethodInterpreter.Interpretation in = specializer().interpret(target, given.forCallee(bound));
                if (in == null) {
                    return null;
                }
                result = result.merge(in.returned(), limits);
            }
            return result;
        }

        @Override
        public AVal returnedGiven(String target, AVal summary, GivenObjects classes) {
            if (!mayTellMore(target, summary, classes)) {
                return null;
            }
            final MethodInterpreter.Interpretation in = specializer().interpret(target, classes);
            return in == null ? null : in.returned();
        }

        private boolean mayTellMore(String target, AVal summary, GivenObjects classes) {
            if (classes == GivenObjects.NONE || !GivenObjects.mayTellMore(summary, models::hasClass)) {
                return false;
            }
            final int down = specializer().inProgress.size();
            if (down >= limits.of(Limit.CALLS_DOWN)) {
                limits.reached(Limit.CALLS_DOWN, down + 1, target);
                specializer().reached.add(Limit.CALLS_DOWN);
                return false;
            }
            return true;
        }

        @Override
        public Origin origin(int site) {
            return heap.origin(site);
        }

        @Override
        public boolean keepsBefore() {
            return false;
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
            return deferred.heldOnceKnown(method, field, objects, value);
        }

        @Override
        public AVal returned(String method) {
            final AVal returned = super.returned(method);
            if (returned == null && !results.containsKey(method)
                    && (models.isExact(method) || models.isDispatchable(method))) {
                deferred.need(method);
            }
            return returned;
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
            fixpoint.read(Heap.FIELD, field);
            final boolean awaits = awaitsWriters(field);
            final AVal v = super.field(field);
            // nothing stored yet by writers not interpreted yet: nothing yet, rather than open
            return v == null && awaits ? AVal.PENDING : v;
        }

        @Override
        public AVal held(String method, String field, Collection<Integer> objects, AVal value) {
            fixpoint.read(HELD, field);
            final AVal held = deferred.held(method, field, objects, value);
            if (held == AVal.PENDING) {
                deferred.requestHeld(field);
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
        public boolean keepsBefore() {
            return Analyzer.this.keepsBefore();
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
