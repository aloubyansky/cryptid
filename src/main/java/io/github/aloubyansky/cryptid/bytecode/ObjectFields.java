package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * What the fields of each object hold, kept with the object, as at run time: a method's stores into
 * {@code this} and its parameters are applied by each call to it, to the object it's on and those
 * it's given. The method is interpreted once; a call only fills in what it passes, so its caller
 * isn't interpreted again for it.
 *
 * <p>
 * Objects are known by the sites creating them. What's stored into one that isn't known is in none of
 * them, nor what's stored by a call that isn't known to run one method of the artifact, or by a caller
 * not interpreted: {@link Analyzer} has it by the field's name, for any object. Nothing reads this yet
 * (D26 in {@code docs/design-modelling.md}).
 */
final class ObjectFields {

    /** In place of a site: the value isn't chosen yet, the callers pass it. */
    static final int NOT_CHOSEN = -1;
    /** A target that is {@code this}; parameter {@code p} is {@code -2 - p}. */
    private static final int THIS = -1;

    /**
     * A field of an object, and where what's stored into it was chosen.
     *
     * @param object the site creating it; in what a method stores into what it's given, {@link #THIS}
     *        or a parameter
     * @param field the field, {@code owner.name}
     * @param at the site id of the call passing the value, or of the instruction storing it if it's
     *        the method's own; {@link #NOT_CHOSEN} for what a method is given
     */
    record Stored(int object, String field, int at) {
    }

    /** A value and where it was chosen. */
    private record Chosen(int at, AVal value) {
    }

    /** A call of a method's latest interpretation. */
    private record Caller(String method, CallSite call) {
    }

    private final Reads reads;
    private final HeapView heap;
    /** The latest interpretation of each method interpreted since the last {@link #settle}. */
    private final Map<String, MethodInterpreter.Interpretation> interpreted = new LinkedHashMap<>();
    /** Method -> what it stores into what it's given, by itself and through its calls, in its own terms. */
    private final Map<String, Map<Stored, AVal>> given = new HashMap<>();
    /** Method -> calling method -> its calls to it. */
    private final Map<String, Map<String, List<CallSite>>> callers = new HashMap<>();
    /** Method -> the methods it calls, to replace its calls once it's interpreted again. */
    private final Map<String, Set<String>> called = new HashMap<>();
    /** Object -> what its fields hold. */
    private final Map<Integer, Map<Stored, AVal>> held = new HashMap<>();
    /** The methods whose callers don't have what they store yet, each once. */
    private final Deque<String> grown = new ArrayDeque<>();
    private final Set<String> queued = new HashSet<>();

    /**
     * Creates the fields of an analysis's objects.
     *
     * @param reads what's known, without noting what's read
     * @param heap the objects as published
     */
    ObjectFields(Reads reads, HeapView heap) {
        this.reads = reads;
        this.heap = heap;
    }

    /**
     * What the fields of an object hold.
     *
     * @param site the site creating it
     * @return the values, each with where it was chosen
     */
    Map<Stored, AVal> of(int site) {
        return Collections.unmodifiableMap(held.getOrDefault(site, Map.of()));
    }

    /** Takes a method's latest interpretation, for the next {@link #settle}. */
    void interpreted(String method, MethodInterpreter.Interpretation in) {
        interpreted.put(method, in);
    }

    /**
     * Applies what the methods interpreted since the last time store, and their calls. Must be once
     * nothing is left to interpret: what a call is given may grow until then.
     */
    void settle() {
        if (interpreted.isEmpty()) {
            return;
        }
        interpreted.forEach((method, in) -> calls(method, in.calls()));
        interpreted.forEach((method, in) -> {
            for (Store s : in.stores()) {
                if (s instanceof Store.ToField f) {
                    final List<Chosen> values = new ArrayList<>(2);
                    choose(f.value(), method, f.at(), values);
                    add(method, targets(f.object(), method), f.field(), values);
                }
            }
            for (String callee : called.getOrDefault(method, Set.of())) {
                for (CallSite call : callers.get(callee).get(method)) {
                    apply(callee, new Caller(method, call));
                }
            }
        });
        interpreted.clear();
        for (String method = grown.poll(); method != null; method = grown.poll()) {
            queued.remove(method);
            final Map<String, List<CallSite>> by = callers.get(method);
            if (by == null) {
                continue;
            }
            for (Map.Entry<String, List<CallSite>> caller : by.entrySet()) {
                for (CallSite call : caller.getValue()) {
                    apply(method, new Caller(caller.getKey(), call));
                }
            }
        }
    }

    /** Replaces a method's calls with those of its latest interpretation. */
    private void calls(String method, List<CallSite> calls) {
        final Set<String> before = called.remove(method);
        if (before != null) {
            for (String callee : before) {
                callers.get(callee).remove(method);
            }
        }
        Set<String> now = null;
        for (CallSite call : calls) {
            final String callee = callee(call);
            if (callee != null) {
                if (now == null) {
                    now = new HashSet<>();
                    called.put(method, now);
                }
                now.add(callee);
                callers.computeIfAbsent(callee, k -> new HashMap<>()).computeIfAbsent(method, k -> new ArrayList<>(1))
                        .add(call);
            }
        }
    }

    /** The one method of the artifact a call runs, or {@code null}; also for a method reference, which passes nothing known. */
    private String callee(CallSite call) {
        if (call.index < 0 || !reads.models().hasClass(call.owner)) {
            return null;
        }
        final String named = call.owner + "." + call.name + call.descriptor;
        return call.name.equals("<init>") ? named : Callee.inJar(reads.models(), call, named);
    }

    /** Applies what a method stores into what it's given to what a call gives it. */
    private void apply(String callee, Caller by) {
        final Map<Stored, AVal> stores = given.get(callee);
        if (stores == null) {
            return;
        }
        // a method calling itself adds to what's gone through
        for (Map.Entry<Stored, AVal> e : List.copyOf(stores.entrySet())) {
            final Stored s = e.getKey();
            final AVal object = passed(s.object(), by.call());
            if (object != null) {
                final Set<Integer> targets = targets(object, by.method());
                if (!targets.isEmpty()) {
                    add(by.method(), targets, s.field(), fill(e.getValue(), s.at(), by));
                }
            }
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
            choose(kept, null, value.selectors() == 0 || at == NOT_CHOSEN ? at : call.id, result);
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
     * Takes a value apart: its constants, chosen at a site, and what's given to the method, or are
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
        if (value.params() != 0 || !stored.isEmpty() || !value.objects().isEmpty() || open && !chosen) {
            to.add(new Chosen(NOT_CHOSEN, new AVal(Set.of(), value.completeness(), value.params(), stored, value.objects(),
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

    /** What a method's value may be of the objects known, and of what the method is given; not whether it may be others. */
    private Set<Integer> targets(AVal object, String method) {
        final Set<Integer> result = new HashSet<>();
        heap.sitesOf(object, method, result);
        if (object.mayBeThis()) {
            result.add(THIS);
        }
        for (int p = 0; p < AVal.MAX_PARAMS && object.params() >>> p != 0; p++) {
            if ((object.params() & 1L << p) != 0) {
                result.add(-2 - p);
            }
        }
        return result;
    }

    /** Adds values to a field: of an object, or in what a method stores into what it's given. */
    private void add(String method, Collection<Integer> objects, String field, List<Chosen> values) {
        for (int object : objects) {
            final Map<Stored, AVal> stores = object >= 0 ? held.computeIfAbsent(object, k -> new HashMap<>())
                    : given.computeIfAbsent(method, k -> new HashMap<>());
            for (Chosen c : values) {
                final Stored key = new Stored(object, field, c.at());
                final AVal before = stores.get(key);
                final AVal merged = before == null ? c.value() : before.merge(c.value());
                if (merged != before) {
                    stores.put(key, merged);
                    if (object < 0 && queued.add(method)) {
                        grown.add(method);
                    }
                }
            }
        }
    }
}
