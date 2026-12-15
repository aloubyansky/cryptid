package io.github.aloubyansky.cryptid.bytecode;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Comparator;
import java.util.Deque;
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
 * {@code Map.get}, gives nothing, and is counted ({@link #unknownOriginReads}). Reads on other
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

    /** Specializations evaluated for one call at most. */
    static final int MAX_COMBINATIONS = 16;

    /** Rounds interpreting a group of methods depending on each other, and all methods together, at most. */
    private static final int MAX_ROUNDS = 10;

    /** Maximum nesting of on-demand target settling during interpretation. */
    private static final int MAX_ON_DEMAND_DEPTH = 32;

    private final JarModels models;
    private final Map<String, AVal> fields = new HashMap<>();
    /** The calls whose order {@link CallSite#ordered} answers, or {@code null} for none. */
    private Predicate<CallSite> orderOf;
    /** Whether the guards of calls are recorded, {@link CallSite#guards}. */
    private boolean guards;
    /** What methods of other artifacts return. */
    private ExternalReturns externalReturns = ExternalReturns.NONE;
    /** method and constants bound -> its interpretation specialized on them, {@code null} if it can't be */
    private final Map<String, MethodInterpreter.Interpretation> specialized = new HashMap<>();
    /** The specializations being made, for recursion. */
    private final Set<String> specializingNow = new HashSet<>();
    /** allocation site -> the enum constant its object is, stored into its field by the enum's static initializer */
    private final Map<Integer, StaticField> enumObjects = new HashMap<>();
    /** enum class -> its constants' ordinals, by name, read from its static initializer */
    private final Map<String, Map<String, Integer>> ordinals = new HashMap<>();
    /** switch map field, {@code owner.name} -> per ordinal of the enum it maps, the case */
    private final Map<String, Map<Integer, Integer>> switchMaps = new HashMap<>();

    /** The objects of the analysis: allocations, what exact methods return, map entries. */
    // a lambda, not this.returns::get: a method reference would read the field now, before it's assigned below
    private final Heap heap = new Heap(m -> returnOf(m), new Heap.Tracker() {
        @Override
        public void read(int kind, int id) {
            Analyzer.this.read(key(kind, id));
        }

        @Override
        public void read(int kind, String name) {
            Analyzer.this.read(key(kind, name));
        }

        @Override
        public void changed(int kind, int id) {
            Analyzer.this.changed(key(kind, id));
        }

        @Override
        public void changed(int kind, String name) {
            Analyzer.this.changed(key(kind, name));
        }
    });
    /** method -> the constants it may return, and the parameters it may return unchanged */
    private final Map<String, AVal> returns = new HashMap<>();
    /** Methods returning their receiver, as interpreted, e.g. a builder's setters. */
    private final Set<String> returnsReceiver = new HashSet<>();
    /**
     * Per method, its latest interpretation by {@link #analyze}, kept while nothing it read has
     * changed since: interpreting it again would give the same.
     */
    private final Map<String, Memo> memos = new HashMap<>();
    /**
     * What the interpretation under way reads, by {@link #key}: the {@link #version} each had
     * changed at when first read; {@code null} if none is recorded.
     */
    private Map<Long, Long> reading;
    /** Methods currently being interpreted, to avoid re-entering cycles during on-demand settling. */
    private final Set<String> interpreting = new HashSet<>();
    /** Methods of the {@link #analyze} under way, including any settled on demand. */
    private List<ClassModel> activeOwners;
    private List<MethodModel> activeMethodModels;
    private List<String> activeKeys;
    private Set<String> activeSeen;
    /** Counts changes to what interpretations read. */
    private long version;
    /** What interpretations read, by {@link #key} -> the {@link #version} it last changed at. */
    private final Map<Long, Long> changedAt = new HashMap<>();
    /** Names of fields and methods, numbered for {@link #key}. */
    private final Map<String, Integer> names = new HashMap<>();
    /** Kinds of what interpretations read, besides the heap's ({@link Heap#ORIGIN} and on). */
    private static final int FIELD = 1;
    private static final int RETURN = 2;
    private static final int RETURNS_RECEIVER = 3;

    /**
     * A method's latest interpretation.
     *
     * @param reads what it read, by {@link #key}, and the {@link #version} each had changed at when
     *        first read, in pairs
     * @param result its call sites and returned value
     */
    private record Memo(long[] reads, MethodResult result) {
    }

    private int nextId;
    /** Stable ids for allocation and call sites, by method and element index. */
    private final Map<String, Integer> siteIds = new HashMap<>();
    /** Rounds of the last {@link #analyze}, and whether it reached its fixpoint within them. */
    private int rounds;
    private boolean converged;
    /** Reusable environment for fixpoint rounds (avoids per-method allocation). */
    private final MethodEnv fixpointEnv = new FixpointEnv();

    /** Methods whose bytecode couldn't be interpreted, e.g. because of malformed code. */
    public int failedMethods;

    /** Interpretations of methods by {@link #analyze}, each round's counted. */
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
     * there say, instead of nothing known. The summaries of the calls an {@link #analyze} makes
     * must be {@linkplain ExternalReturns#prepare prepared} before it, from {@link #externalCalls}.
     *
     * @param returns the summaries
     */
    public void externalReturns(ExternalReturns returns) {
        this.externalReturns = returns;
    }

    /**
     * The calls all methods make to methods of classes this analyzer hasn't read that return a
     * value: what {@link ExternalReturns#prepare} is given before {@link #analyze()}.
     *
     * @return the called methods, {@code owner.name+descriptor} as referenced
     */
    public Set<String> externalCalls() {
        return models.externalCalls();
    }

    /**
     * The calls some methods make to methods of classes this analyzer hasn't read that return a
     * value, from the instructions alone: what {@link ExternalReturns#prepare} is given before
     * interpreting the methods.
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
    public AVal.Passed returnSummary(String method) {
        final AVal returned = models.isExact(method) ? returns.get(method) : null;
        return returned == null ? null : returned.passed();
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
     * Returns the classes the classes read reference, in their constant pools, that are neither
     * among them nor known, e.g. in no analyzed artifact and not the JDK's: where {@link
     * Availability} starts.
     *
     * @param known whether a class is known to exist, by internal name; asked once per name
     * @return internal name of a class read -> the unknown classes it references, sorted; empty if
     *         none
     */
    public Map<String, Set<String>> missingReferences(Predicate<String> known) {
        return models.missingReferences(known);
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
    public Set<String> methodsCalling(Predicate<CallSite> test) {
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
    public <K> Map<K, Set<String>> methodsCalling(Map<K, Predicate<CallSite>> tests) {
        return models.methodsCalling(tests);
    }

    /**
     * The number of rounds over all methods the last {@link #analyze} took, after settling groups of
     * methods in the order of their dependencies: 0 if that settled them all.
     *
     * @return the rounds, at most {@value #MAX_ROUNDS}
     */
    public int rounds() {
        return rounds;
    }

    /**
     * Whether the last {@link #analyze} reached its fixpoint, rather than stopping at the cap of
     * {@value #MAX_ROUNDS} rounds.
     *
     * @return {@code true} if field values and returned constants settled
     */
    public boolean converged() {
        return converged;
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
        converged = false;
        rounds = 0;
        final List<ClassModel> owners = new ArrayList<>();
        final List<MethodModel> methodModels = new ArrayList<>();
        final List<String> keys = new ArrayList<>();
        for (ClassModel cm : models.classes()) {
            final String className = cm.thisClass().asInternalName();
            for (MethodModel mm : cm.methods()) {
                final String method = className + "." + mm.methodName().stringValue() + mm.methodType().stringValue();
                if (methods == null || methods.contains(method)) {
                    owners.add(cm);
                    methodModels.add(mm);
                    keys.add(method);
                }
            }
        }
        final int requested = keys.size();
        activeOwners = owners;
        activeMethodModels = methodModels;
        activeKeys = keys;
        activeSeen = new HashSet<>(keys);
        try {
            // values only grow, so what a method gets before something it depends on is known stays, e.g.
            // open for a call whose callee wasn't interpreted: methods come after those they depend on
            DependencyOrder.visit(List.copyOf(keys), models,
                    (group, from, to) -> settle(owners, methodModels, keys, group, from, to));
            // each round interprets the methods something they read changed for since their latest
            // interpretation, in an earlier analysis too: the others would give the same again
            for (int round = 0; round < MAX_ROUNDS; round++) {
                boolean dirty = false;
                for (int i = 0; i < keys.size(); i++) {
                    dirty |= stale(keys.get(i));
                }
                if (!dirty) {
                    converged = true;
                    break;
                }
                rounds++;
                for (int i = 0; i < keys.size(); i++) {
                    if (stale(keys.get(i))) {
                        interpret(owners.get(i), methodModels.get(i), keys.get(i));
                    }
                }
            }
        } finally {
            activeOwners = null;
            activeMethodModels = null;
            activeKeys = null;
            activeSeen = null;
        }
        final List<MethodResult> results = new ArrayList<>(requested);
        for (int i = 0; i < requested; i++) {
            results.add(memos.get(keys.get(i)).result());
        }
        return results;
    }

    /**
     * Interprets a group of methods depending on each other until their values reach a fixpoint,
     * or for {@link #MAX_ROUNDS} rounds. What the group depends on besides is settled already.
     */
    private void settle(List<ClassModel> owners, List<MethodModel> methodModels, List<String> keys, int[] group, int from,
            int to) {
        for (int round = 0; round < MAX_ROUNDS; round++) {
            boolean dirty = false;
            for (int i = from; i < to; i++) {
                final int m = group[i];
                if (stale(keys.get(m))) {
                    dirty = true;
                    interpret(owners.get(m), methodModels.get(m), keys.get(m));
                }
            }
            if (!dirty) {
                return;
            }
        }
    }

    /** Whether a method has no interpretation, or something its latest read has changed since. */
    private boolean stale(String method) {
        final Memo m = memos.get(method);
        if (m == null) {
            return true;
        }
        final long[] reads = m.reads();
        for (int i = 0; i < reads.length; i += 2) {
            if (changedAt.getOrDefault(reads[i], 0L) > reads[i + 1]) {
                return true;
            }
        }
        return false;
    }

    /** Interprets a method of the fixpoint, recording what it read. */
    private void interpret(ClassModel cm, MethodModel mm, String method) {
        final String className = cm.thisClass().asInternalName();
        final String source = JarModels.sourceFile(cm, className);
        final Map<Long, Long> outer = reading;
        final Set<Integer> outerRecorded = heap.begin();
        reading = new HashMap<>();
        interpreting.add(method);
        heap.forget(method);
        final List<CallSite> calls = new ArrayList<>();
        // a method without code returns what code outside the analysis gives
        AVal returned = AVal.unknown(AVal.Unknown.of(AVal.Cause.CALL, method, method, -1));
        interpretations++;
        try {
            if (mm.code().isPresent()) {
                try {
                    final MethodInterpreter.Interpretation in = MethodInterpreter.interpret(
                            fixpointEnv, method, source, mm, mm.code().get(), null);
                    calls.addAll(in.calls());
                    returned = in.returned();
                } catch (RuntimeException e) {
                    failedMethods++;
                    returned = AVal.unknown(AVal.Unknown.of(AVal.Cause.LIMIT, "failed", method, -1));
                }
            }
            heap.commit();
            final long[] reads = new long[reading.size() * 2];
            int i = 0;
            for (Map.Entry<Long, Long> e : reading.entrySet()) {
                reads[i++] = e.getKey();
                reads[i++] = e.getValue();
            }
            memos.put(method, new Memo(reads, new MethodResult(className, method, source, calls, returned)));
        } finally {
            interpreting.remove(method);
            heap.restore(outerRecorded);
            reading = outer;
        }
        if (models.isExact(method) || models.isDispatchable(method)) {
            putReturn(method, returned);
        }
        if (returned.mayBeThis() && returnsReceiver.add(method)) {
            changed(key(RETURNS_RECEIVER, method));
        }
    }

    /**
     * Settles a method's closure on demand before its summary is read, when an interpretation
     * resolves a call to a target not yet interpreted (or stale), e.g. by inheritance or by the
     * receiver's class, including through a JDK or external supertype.
     */
    private void ensureSettled(String method) {
        if (reading == null || heap.frozen > 0
                || interpreting.size() >= MAX_ON_DEMAND_DEPTH
                || interpreting.contains(method)) {
            return;
        }
        if (memos.containsKey(method)) {
            if ((activeSeen != null && activeSeen.contains(method)) || !stale(method)) {
                return;
            }
            final int dot = method.lastIndexOf('.', method.indexOf('('));
            if (dot < 0) {
                return;
            }
            final String owner = method.substring(0, dot);
            final ClassModel cm = models.classModel(owner);
            if (cm == null) {
                return;
            }
            final MethodModel mm = models.findMethod(owner, method.substring(dot + 1));
            if (mm == null) {
                return;
            }
            if (activeSeen != null && activeSeen.add(method)) {
                activeOwners.add(cm);
                activeMethodModels.add(mm);
                activeKeys.add(method);
            }
            interpret(cm, mm, method);
            return;
        }
        final int dot = method.lastIndexOf('.', method.indexOf('('));
        if (dot < 0 || models.classModel(method.substring(0, dot)) == null) {
            return;
        }
        // any dependency already in memos had its own closure settled when first interpreted
        final Set<String> unmemoized = new TreeSet<>();
        final Deque<String> todo = new ArrayDeque<>();
        unmemoized.add(method);
        todo.add(method);
        final Consumer<String> add = dep -> {
            if (!memos.containsKey(dep) && !interpreting.contains(dep) && unmemoized.add(dep)) {
                todo.add(dep);
            }
        };
        while (!todo.isEmpty()) {
            models.dependencies(todo.pop(), add);
        }
        final List<ClassModel> subOwners = new ArrayList<>(unmemoized.size());
        final List<MethodModel> subMethodModels = new ArrayList<>(unmemoized.size());
        final List<String> subKeys = new ArrayList<>(unmemoized.size());
        for (String m : unmemoized) {
            final int d = m.lastIndexOf('.', m.indexOf('('));
            if (d < 0) {
                continue;
            }
            final String owner = m.substring(0, d);
            final ClassModel cm = models.classModel(owner);
            if (cm == null) {
                continue;
            }
            final MethodModel mm = models.findMethod(owner, m.substring(d + 1));
            if (mm == null) {
                continue;
            }
            subOwners.add(cm);
            subMethodModels.add(mm);
            subKeys.add(m);
            if (activeSeen != null && activeSeen.add(m)) {
                activeOwners.add(cm);
                activeMethodModels.add(mm);
                activeKeys.add(m);
            }
        }
        if (subKeys.isEmpty()) {
            return;
        }
        if (subKeys.size() == 1) {
            interpret(subOwners.get(0), subMethodModels.get(0), subKeys.get(0));
            return;
        }
        DependencyOrder.visit(subKeys, models,
                (group, from, to) -> settle(subOwners, subMethodModels, subKeys, group, from, to));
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
        final ObjectCalls calls = new ObjectCalls(results);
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
                            calls.expand(new AVal.StoredParam(p.method(), p.index(), List.of(new AVal.Alloc(o))), null, "",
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
        return heap.onCall(v, call.receiver(), call.args(), call.signature(), caller, caller + "#" + call.id()).stored();
    }

    /**
     * The field reads on objects of unknown origin, which give nothing: {@code method#index}.
     *
     * @return the reads, in no particular order
     */
    public Set<String> unknownOriginReads() {
        return heap.unknownOriginReads();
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
        final MethodInterpreter.Interpretation in = specialized(method, bound, null, null);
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
        final MethodInterpreter.Interpretation in = specialized(method, null, storedIn, bound);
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
        final MethodInterpreter.Interpretation in = specialized(method, bound, null, null);
        return in == null ? null : in.returned().passed();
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

    private long key(int kind, String name) {
        return key(kind, names.computeIfAbsent(name, k -> names.size()));
    }

    private void changed(long key) {
        changedAt.put(key, ++version);
    }

    private void read(long key) {
        if (reading != null && !reading.containsKey(key)) {
            reading.put(key, changedAt.getOrDefault(key, 0L));
        }
    }

    private AVal fieldValue(String key) {
        read(key(FIELD, key));
        return fields.get(key);
    }

    private AVal returnOf(String method) {
        ensureSettled(method);
        read(key(RETURN, method));
        return returns.get(method);
    }

    private boolean returnsReceiverRead(String method) {
        // String and int methods can't return their receiver (a parsed class isn't java/lang/String)
        if (!method.endsWith(")Ljava/lang/String;") && !method.endsWith(")I")
                && (models.isExact(method) || models.isDispatchable(method))) {
            ensureSettled(method);
        }
        read(key(RETURNS_RECEIVER, method));
        return returnsReceiver.contains(method);
    }

    private int siteId(String method, int index) {
        return siteIds.computeIfAbsent(method + "#" + index, k -> nextId++);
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
            changed(key(FIELD, key));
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
            changed(key(RETURN, method));
        }
    }

    private Map<String, Integer> enumOrdinals(String owner) {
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

    private Integer switchMapCase(String mapOwner, String mapName, int ordinal) {
        return switchMaps.computeIfAbsent(mapOwner + "." + mapName, k -> {
            final Map<Integer, Integer> cases = new HashMap<>();
            final List<CodeElement> code = models.staticInitializer(mapOwner);
            for (int i = 0; i + 4 < code.size(); i++) {
                if (code.get(i) instanceof FieldInstruction m && m.opcode() == Opcode.GETSTATIC
                        && m.name().stringValue().equals(mapName)
                        && code.get(i + 1) instanceof FieldInstruction e && e.opcode() == Opcode.GETSTATIC
                        && code.get(i + 2) instanceof InvokeInstruction o && o.name().stringValue().equals("ordinal")
                        && code.get(i + 3) instanceof ConstantInstruction ci && ci.constantValue() instanceof Integer value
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

    private MethodInterpreter.Interpretation specialized(String method, Object[] bound, String storedIn, Object[] storedBound) {
        final String key = method + Arrays.toString(bound)
                + (storedIn == null ? "" : storedIn + Arrays.toString(storedBound));
        if (specialized.containsKey(key)) {
            return specialized.get(key);
        }
        if (!specializingNow.add(key)) {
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
        specializingNow.remove(key);
        specialized.put(key, in);
        return in;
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
            return Analyzer.this.enumOrdinals(enumOwner);
        }

        @Override
        public Integer switchMapCase(String mapOwner, String mapName, int ordinal) {
            return Analyzer.this.switchMapCase(mapOwner, mapName, ordinal);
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
            return Analyzer.this.enumOrdinals(enumOwner);
        }

        @Override
        public Integer switchMapCase(String mapOwner, String mapName, int ordinal) {
            return Analyzer.this.switchMapCase(mapOwner, mapName, ordinal);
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
                final MethodInterpreter.Interpretation in = specialized(target, bound, storedIn, storedBound);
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
