package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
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
import java.util.function.Function;
import java.util.function.Predicate;

import io.github.aloubyansky.cryptid.program.CallGraph;
import io.github.aloubyansky.cryptid.program.Calls;

/**
 * Applies what methods store at the calls to them, as at run time: a method's stores into {@code this}
 * and its parameters go, at each call to it, in any artifact, into the object the call is on and those
 * it passes, in the {@link ProgramHeap}. The method is interpreted once; a call only fills in what it
 * passes, so its caller isn't interpreted again for it.
 *
 * <p>
 * What isn't interpreted yet, or is called by something that isn't seen, {@link #open} tells.
 *
 * <p>
 * Used between rounds, by one thread; {@link #open} by any while questions are asked.
 */
final class StoresAtCalls {

    /** A target that is {@code this}; parameter {@code p} is {@code -2 - p}. */
    private static final int THIS = -1;

    /**
     * A method as an artifact has it.
     *
     * @param artifact the artifact's path
     * @param name {@code owner.name+descriptor}
     */
    record Method(String artifact, String name) {
        static final Comparator<Method> ORDER = Comparator.comparing(Method::artifact).thenComparing(Method::name);
    }

    /**
     * Why a field may hold more than what's kept.
     *
     * @param missing the methods to interpret first
     * @param unseen the methods storing into it that something not seen may call, on any object and
     *        with any value: the JDK, through a method handle, or, as it's reached and nothing in the
     *        program calls it, what calls entry points; and those that can't be interpreted
     */
    record Open(Set<Method> missing, Set<String> unseen) {
    }

    /** A value and where it was chosen. */
    private record Chosen(int at, AVal value) {
    }

    /** A store into what a method is given, or of it, and whether the code doing it may run. */
    private record Given(ProgramHeap.Stored stored, boolean runs) {
    }

    /** A call of a method's latest interpretation, and whether that method may run. */
    private record Caller(Method by, CallSite call, boolean runs) {
        String method() {
            return by.name();
        }
    }

    private final ProgramHeap heap;
    private final Calls program;
    private final CallGraph graph;
    private final Function<String, Collection<Method>> writers;
    private final Predicate<Method> runs;
    /** Artifact -> its objects as published. */
    private final Map<String, HeapView> views = new HashMap<>();
    /** Methods interpreted -> the methods their calls name, to replace those once interpreted again. */
    private final Map<Method, Set<String>> called = new HashMap<>();
    /** Methods that can't be interpreted. */
    private final Set<Method> failed = new HashSet<>();
    /** Method as calls name it -> the calls. */
    private final Map<String, List<Caller>> callers = new HashMap<>();
    /** Method -> what it stores depending on what it's given, by itself and through its calls, in its own terms. */
    private final Map<String, Map<Given, AVal>> given = new HashMap<>();
    /** Method as calls name it -> the methods in {@link #given} such a call may run. */
    private final Map<String, List<String>> storing = new HashMap<>();
    /** The methods whose callers don't have what they store yet, each once. */
    private final Deque<String> grown = new ArrayDeque<>();
    private final Set<String> queued = new HashSet<>();

    /**
     * Creates what applies a program's stores.
     *
     * @param heap what they go into
     * @param program which calls may run a method
     * @param graph the methods calling a method, interpreted or not
     * @param writers the methods storing into a field, {@code owner.name}, in every artifact
     * @param runs whether a method may run: what one that doesn't stores only counts for what objects are given (D27, D28)
     */
    StoresAtCalls(ProgramHeap heap, Calls program, CallGraph graph, Function<String, Collection<Method>> writers,
            Predicate<Method> runs) {
        this.heap = heap;
        this.program = program;
        this.graph = graph;
        this.writers = writers;
        this.runs = runs;
    }

    /**
     * Why a field may hold more than the heap says for an object and for {@link ProgramHeap#ANY_OBJECT}.
     *
     * @param field the field, {@code owner.name}
     * @return the reasons, both empty if it holds no more
     */
    Open open(String field) {
        return open(field, false);
    }

    /** As {@link #open(String)}, with {@code all} also for what code that never runs stores. */
    Open open(String field, boolean all) {
        final Set<Method> missing = new TreeSet<>(Method.ORDER);
        final Set<String> unseen = new TreeSet<>();
        final Set<Method> seen = new HashSet<>(writers.apply(field));
        final Deque<Method> todo = new ArrayDeque<>(seen);
        for (Method m = todo.poll(); m != null; m = todo.poll()) {
            if (!all && !runs.test(m)) {
                continue;
            }
            if (!called.containsKey(m)) {
                missing.add(m);
                continue;
            }
            if (failed.contains(m)) {
                unseen.add(m.name());
                continue;
            }
            boolean stores = false;
            boolean elsewhere = false;
            for (Given g : given.getOrDefault(m.name(), Map.of()).keySet()) {
                final ProgramHeap.Stored s = g.stored();
                if ((all || g.runs()) && s.field().equals(field)) {
                    stores = true;
                    elsewhere |= s.object() != THIS;
                }
            }
            if (!stores) {
                continue;
            }
            // what calls a constructor unseen makes another object than those known
            final boolean known = !elsewhere && m.name().contains(".<init>(");
            boolean isCalled = false;
            for (String named : program.named(m.name())) {
                for (int id : graph.methods(named)) {
                    for (int caller : graph.callers(id)) {
                        isCalled = true;
                        final Method by = new Method(graph.artifact(caller), graph.methodKey(caller));
                        if (seen.add(by)) {
                            todo.add(by);
                        }
                    }
                    if (!known && graph.isReferredTo(id)) {
                        unseen.add(m.name());
                    }
                }
            }
            if (!known && (!isCalled || program.jdkMayCall(m.name()))) {
                unseen.add(m.name());
            }
        }
        return new Open(missing, unseen);
    }

    /**
     * Applies what methods interpreted store, and their calls. Must be once nothing is left to
     * interpret, in any artifact: what a call is given may grow until then.
     *
     * @param artifact the artifact's path
     * @param objects its objects as published
     * @param interpreted the latest interpretation of each method interpreted since the last time,
     *        {@code null} for one that has none
     */
    void add(String artifact, HeapView objects, Map<String, MethodInterpreter.Interpretation> interpreted) {
        views.put(artifact, objects);
        // in the same order whatever the threads interpreted first
        final List<String> methods = new ArrayList<>(interpreted.keySet());
        Collections.sort(methods);
        for (String name : methods) {
            final Method method = new Method(artifact, name);
            final boolean mayRun = runs.test(method);
            final MethodInterpreter.Interpretation in = interpreted.get(name);
            if (in == null) {
                called.put(method, Set.of());
                failed.add(method);
                continue;
            }
            calls(method, in.calls(), mayRun);
            for (Store s : in.stores()) {
                if (s instanceof Store.ToField f) {
                    final List<Chosen> values = new ArrayList<>(2);
                    choose(f.value(), name, f.at(), values);
                    store(name, targets(f.object(), method), f.field(), values, mayRun, true);
                }
            }
        }
    }

    /**
     * What an object is given for the fields a method stores a parameter into.
     *
     * @param p the parameter
     * @param object the site creating the object
     * @param order the order of the values
     */
    ObjectSetup givenTo(AVal.StoredParam p, int object, Comparator<ProgramHeap.Giver> order) {
        final Map<ProgramHeap.Giver, AVal> values = new TreeMap<>(order);
        boolean more = false;
        for (String field : fieldsStoring(p.method(), p.index())) {
            heap.given(object, field).forEach((by, v) -> values.merge(by, v, AVal::merge));
            more |= !heap.given(ProgramHeap.ANY_OBJECT, field).isEmpty();
        }
        return new ObjectSetup(values, more);
    }

    /** The fields a method stores one of its parameters into, of any object. */
    Set<String> fieldsStoring(String method, int param) {
        final Set<String> fields = new TreeSet<>();
        for (Map.Entry<Given, AVal> e : given.getOrDefault(method, Map.of()).entrySet()) {
            if ((e.getValue().params() >>> param & 1) != 0) {
                fields.add(e.getKey().stored().field());
            }
        }
        return fields;
    }

    /** Applies what's added until every caller has what the methods it calls store. */
    void settle() {
        for (String method = grown.poll(); method != null; method = grown.poll()) {
            queued.remove(method);
            for (String named : program.named(method)) {
                // a method calling itself adds none
                for (Caller c : callers.getOrDefault(named, List.of())) {
                    if (runs(c.call(), named, method)) {
                        apply(method, c);
                    }
                }
            }
        }
    }

    /** Replaces a method's calls with those of its latest interpretation, and applies what's known of those they run. */
    private void calls(Method method, List<CallSite> calls, boolean mayRun) {
        final Set<String> before = called.get(method);
        if (before != null) {
            for (String named : before) {
                callers.get(named).removeIf(c -> c.by().equals(method));
            }
        }
        Set<String> now = Set.of();
        for (CallSite call : calls) {
            if (program.classes().get(call.owner) == null) {
                continue;
            }
            final String named = program.declared(call.owner + "." + call.name + call.descriptor);
            if (now.isEmpty()) {
                now = new HashSet<>();
            }
            now.add(named);
            final Caller caller = new Caller(method, call, mayRun);
            callers.computeIfAbsent(named, k -> new ArrayList<>(2)).add(caller);
            // the others are applied as they grow
            for (String callee : List.copyOf(storing.getOrDefault(named, List.of()))) {
                if (!queued.contains(callee) && runs(call, named, callee)) {
                    apply(callee, caller);
                }
            }
        }
        called.put(method, now);
    }

    /** Whether a call may run a method, one of those {@link Calls#named} gives being what it names. */
    private boolean runs(CallSite call, String named, String method) {
        return Callee.isVirtual(call) ? program.mayRun(call.receiverTypes, method) : named.equals(method);
    }

    /** Applies what a method stores to what a call gives it. */
    private void apply(String callee, Caller by) {
        // a method calling itself adds to what's gone through
        for (Map.Entry<Given, AVal> e : List.copyOf(given.get(callee).entrySet())) {
            final ProgramHeap.Stored s = e.getKey().stored();
            final boolean mayRun = e.getKey().runs() && by.runs();
            final Set<Integer> targets = s.object() >= 0 || s.object() == ProgramHeap.ANY_OBJECT ? Set.of(s.object())
                    : targets(passed(s.object(), by.call()), by.by());
            store(by.method(), targets, s.field(), fill(e.getValue(), s.at(), by), mayRun, s.object() < 0);
        }
    }

    /** What a call passes as {@code this} or a parameter, or {@code null} if it doesn't. */
    private static AVal passed(int target, CallSite call) {
        if (target != THIS) {
            final int p = -2 - target;
            return p < call.args.length ? call.args[p] : null;
        }
        return call.isStatic ? null : call.receiver;
    }

    /** A value a method stores, in the terms of a method calling it: with what the call passes in place of what it's given. */
    private List<Chosen> fill(AVal value, int at, Caller by) {
        final List<Chosen> result = new ArrayList<>(2);
        final CallSite call = by.call();
        // this isn't known in the method, which its call makes up for; anything else open stays so
        if (!value.consts().isEmpty() || value.completeness() != AVal.Completeness.EXACT && !value.mayBeThis()
                || !value.stored().isEmpty() || value.hasCreated()) {
            final AVal own = new AVal(value.consts(), value.completeness(), 0, value.stored(), Set.of(), 0, value.causes());
            AVal kept = own;
            for (AVal.Ref o : value.objects()) {
                if (o instanceof AVal.Created) {
                    kept = kept.withObject(o);
                }
            }
            // selected by what the call passes: chosen there
            choose(kept, null, value.selectors() == 0 || at == ProgramHeap.NOT_CHOSEN ? at : call.id, result);
        }
        for (int p = 0; p < call.args.length && p < AVal.MAX_PARAMS && value.params() >>> p != 0; p++) {
            if ((value.params() & 1L << p) != 0) {
                choose(call.args[p], by.method(), call.id, result);
            }
        }
        if (value.mayBeThis() && !call.isStatic) {
            choose(call.receiver, by.method(), call.id, result);
        }
        return result;
    }

    /**
     * Takes a value apart: its constants, or that it isn't known, chosen at a site, and what's given to the method, or are
     * objects, which say themselves where they're from.
     *
     * @param method the method whose value it is, {@code null} if it says already whose fields it was read from
     */
    private static void choose(AVal value, String method, int at, List<Chosen> to) {
        final Set<AVal.StoredParam> stored = method == null ? value.stored() : outOf(value.stored(), method);
        final boolean chosen = !value.consts().isEmpty();
        final boolean open = value.completeness() != AVal.Completeness.EXACT;
        if (chosen) {
            to.add(new Chosen(at, new AVal(value.consts(), value.completeness(), 0, Set.of(), Set.of(), value.selectors(),
                    value.causes())));
        }
        if (!chosen && at != ProgramHeap.NOT_CHOSEN && value.mayBeUnknown()) {
            // not known, which is chosen there as well: whoever reads it is to say where it's from
            to.add(new Chosen(at, new AVal(Set.of(), value.completeness(), 0, Set.of(), Set.of(), value.selectors(),
                    value.causes())));
        }
        if (value.params() != 0 || !stored.isEmpty() || !value.objects().isEmpty() || open && !chosen) {
            to.add(new Chosen(ProgramHeap.NOT_CHOSEN,
                    new AVal(Set.of(), value.completeness(), value.params(), stored, value.objects(),
                            value.selectors(), value.causes())));
        }
    }

    private static Set<AVal.StoredParam> outOf(Set<AVal.StoredParam> stored, String method) {
        for (AVal.StoredParam p : stored) {
            if (p.objects().contains(AVal.RECEIVER)) {
                final List<AVal.StoredParam> result = new ArrayList<>(stored.size());
                for (AVal.StoredParam q : stored) {
                    result.add(q.outOf(method));
                }
                return AVal.ordered(result);
            }
        }
        return stored;
    }

    /**
     * What a method's value may be: objects known, what the method is given, and {@link ProgramHeap#ANY_OBJECT} if it may be
     * another.
     */
    private Set<Integer> targets(AVal object, Method method) {
        final Set<Integer> result = new LinkedHashSet<>();
        if (object == null || !views.get(method.artifact()).sitesOf(object, method.name(), result, THIS)) {
            result.add(ProgramHeap.ANY_OBJECT);
        }
        for (int p = 0; object != null && p < AVal.MAX_PARAMS && object.params() >>> p != 0; p++) {
            if ((object.params() & 1L << p) != 0) {
                result.add(-2 - p);
            }
        }
        return result;
    }

    /**
     * Adds values to a field: of an object, or, if either depends on what the method is given, in what it
     * stores then.
     *
     * @param here whether it's the method that knows the object, not one it calls
     */
    private void store(String method, Set<Integer> objects, String field, List<Chosen> values, boolean mayRun,
            boolean here) {
        for (int object : objects) {
            for (Chosen c : values) {
                final boolean open = object < 0 && object != ProgramHeap.ANY_OBJECT || c.value().params() != 0
                        || c.value().mayBeThis();
                if (here && (object >= 0 || object == ProgramHeap.ANY_OBJECT)) {
                    heap.give(object, field, new ProgramHeap.Giver(method, c.at()), c.value());
                }
                final ProgramHeap.Stored stored = new ProgramHeap.Stored(object, field, c.at());
                if (!open) {
                    if (mayRun) {
                        heap.store(stored, c.value());
                    }
                    continue;
                }
                final Given key = new Given(stored, mayRun);
                Map<Given, AVal> stores = given.get(method);
                if (stores == null) {
                    stores = new HashMap<>();
                    given.put(method, stores);
                    for (String named : program.named(method)) {
                        storing.computeIfAbsent(named, k -> new ArrayList<>(1)).add(method);
                    }
                }
                final AVal before = stores.get(key);
                final AVal merged = before == null ? c.value() : before.merge(c.value());
                if (merged != before) {
                    stores.put(key, merged);
                    if (queued.add(method)) {
                        grown.add(method);
                    }
                }
            }
        }
    }
}
