package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Deque;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import io.github.aloubyansky.cryptid.Limit;
import io.github.aloubyansky.cryptid.bytecode.MethodInterpreter.GivenOnes;
import io.github.aloubyansky.cryptid.program.Calls;

/**
 * The objects the program's calls give methods: a walk up the callers, as far as objects are passed
 * on. Where a caller passes on what it's given itself, what its own callers give it is filled in, so that an
 * object is followed from where it's created to the method asked about, however many calls lie between.
 *
 * <p>
 * A method has an input for each different combination of classes it's given, with all the objects of
 * these: there are as many as different inputs, not as ways to the method. What's found for a method is
 * shared by all that ask for it or for a method it calls, and only what's new of it is passed on.
 * Where only all the objects of {@code this} are asked for ({@link #objectsOfThis}), they're one input.
 *
 * <p>
 * What it's made from grows between rounds of interpreting: it's used for one. Thread-safe.
 */
final class MethodInputResolver {

    /**
     * A method, and which of the objects it's given are asked for.
     *
     * @param all whether only all objects together are asked for: none of use once one isn't known
     */
    private record Key(String method, GivenOnes used, boolean all) {
    }

    /** What's known of a method's inputs. */
    private static final class Node {
        final Key key;
        /** The classes given -> the objects. */
        final Map<List<Set<String>>, MethodInput> inputs = new LinkedHashMap<>();
        /** The calls giving them, {@code null} until looked for. */
        List<Edge> calls;
        /** Those this one's inputs are filled in for. */
        final Set<Node> readers = new LinkedHashSet<>();
        boolean queued;
        /** Given more than are told apart: they're one. */
        boolean merged;
        /** Whether it's merged, or one of those it's made from is. */
        boolean limited;
        /** Whether a method it needs isn't interpreted yet, or one of those it's made from waits for one. */
        boolean waits;
        /** One isn't known where all are asked for: nothing found further up changes that. */
        boolean unknown;

        Node(Key key) {
            this.key = key;
        }
    }

    /** A call to a method, and what of its caller's inputs was filled in already. */
    private static final class Edge {
        final Call call;
        /** The caller's inputs, {@code null} if the call passes on nothing the caller is given. */
        final Node caller;
        final Map<List<Set<String>>, MethodInput> seen;

        Edge(Call call, Node caller) {
            this.call = call;
            this.caller = caller;
            this.seen = caller == null ? null : new HashMap<>();
        }
    }

    private final Facts facts;
    private final LimitMeter limits;
    private final Calls calls;
    private final Map<Key, Node> nodes = new HashMap<>();
    private final Deque<Node> queue = new ArrayDeque<>();

    /**
     * Starts with nothing known.
     *
     * @param facts finds the calls reaching a method, and tells which objects a value is
     * @param calls which calls may run a method
     */
    MethodInputResolver(Facts facts, Calls calls) {
        this.facts = facts;
        this.limits = facts.limits();
        this.calls = calls;
    }

    /**
     * What a method is given.
     *
     * @param inputs the different inputs, {@link MethodInput#NONE} among them where a call may give what
     *        isn't known; none if nothing analyzed calls the method with any object
     * @param limited whether some were too many to tell apart
     */
    record Inputs(Collection<MethodInput> inputs, boolean limited) {
    }

    /**
     * The objects the calls reaching a method give it. The question asked is open if that isn't known yet.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @param used the objects asked for
     * @return its inputs
     */
    synchronized Inputs inputsOf(String method, GivenOnes used) {
        final Node n = node(new Key(method, used, false));
        run(n);
        if (n.waits) {
            facts.leaveOpen();
        }
        final List<MethodInput> inputs = new ArrayList<>(n.inputs.size());
        for (MethodInput in : n.inputs.values()) {
            if (!in.isNobodys()) {
                inputs.add(in);
            }
        }
        return new Inputs(inputs, n.limited);
    }

    /**
     * The objects a method is called on, by class. The question asked is open if that isn't known yet.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @return the sites creating them, {@link MethodInput#ANY} where not known; empty if nothing calls
     *         it on any; {@code null} if one may be of any class
     */
    synchronized Map<String, Set<AVal.Alloc>> objectsOfThis(String method) {
        final Node n = node(new Key(method, new GivenOnes(true, 0), true));
        run(n);
        if (n.unknown) {
            return null;
        }
        if (n.waits) {
            facts.leaveOpen();
        }
        Map<String, Set<AVal.Alloc>> result = Map.of();
        for (MethodInput in : n.inputs.values()) {
            result = MethodInput.either(result, in.self());
        }
        return result;
    }

    private Node node(Key key) {
        Node n = nodes.get(key);
        if (n == null) {
            n = new Node(key);
            nodes.put(key, n);
        }
        if (n.calls == null && !n.unknown) {
            queue(n);
        }
        return n;
    }

    private void queue(Node n) {
        if (!n.queued) {
            n.queued = true;
            queue.add(n);
        }
    }

    /** Goes up the callers until everything about a method is found, or that it can't be known. */
    private void run(Node asked) {
        while (!queue.isEmpty() && !asked.unknown) {
            final Node n = queue.remove();
            n.queued = false;
            if (n.unknown || n != asked && n.calls == null && n.key.all() && n.readers.stream().allMatch(r -> r.unknown)) {
                // nobody needs it; it's queued again if somebody does
                continue;
            }
            boolean grown = false;
            if (n.calls == null) {
                n.calls = new ArrayList<>();
                // asked apart: whether these wait for a method says nothing of the question's other parts
                final boolean[] found = new boolean[1];
                final boolean complete = facts.ask(() -> found[0] = findCalls(n)).isPresent();
                n.waits |= !complete;
                grown = found[0] | !complete;
            }
            for (Edge e : n.unknown ? List.<Edge> of() : n.calls) {
                if (e.caller != null && !n.unknown) {
                    final boolean waits = e.caller.waits && !e.caller.unknown;
                    grown |= waits && !n.waits;
                    n.waits |= waits;
                    grown |= e.caller.limited && !n.limited;
                    n.limited |= e.caller.limited;
                    grown |= fillIn(n, e);
                }
            }
            if (grown) {
                n.readers.forEach(this::queue);
            }
        }
    }

    /** Finds the calls giving a method its inputs, and adds those that pass on nothing. */
    private boolean findCalls(Node n) {
        final String method = n.key.method();
        final GivenOnes used = n.key.used();
        final List<Call> reaching = facts.callsReaching(method);
        boolean grown = calls.jdkMayCall(method) && add(n, MethodInput.NONE);
        if (!grown && reaching.isEmpty()) {
            // nobody gives it anything: what its calls pass on of it is no object, what they choose beside it stays
            grown = add(n, MethodInput.nobody(method));
        }
        for (Call c : reaching) {
            if (n.unknown) {
                break;
            }
            final CallSite cs = c.call();
            boolean onThis = used.self() && !cs.isStatic() && cs.receiver().mayBeThis();
            long passed = !used.self() || cs.isStatic() ? 0 : cs.receiver().params();
            for (int p = 0; p < cs.args.length && p < AVal.MAX_PARAMS; p++) {
                if ((used.params() & 1L << p) != 0) {
                    onThis |= cs.args[p].mayBeThis();
                    passed |= cs.args[p].params();
                }
            }
            if (!onThis && passed == 0) {
                grown |= give(n, c, MethodInput.NONE);
            } else {
                final Node caller = node(new Key(c.caller().method(), new GivenOnes(onThis, passed), n.key.all()));
                caller.readers.add(n);
                n.calls.add(new Edge(c, caller));
            }
        }
        return grown;
    }

    /** Fills in what's new of a caller's inputs; whether the method is given more for it. */
    private boolean fillIn(Node n, Edge e) {
        boolean grown = false;
        // a method calling itself is given what it passes on
        for (Map.Entry<List<Set<String>>, MethodInput> in : List.copyOf(e.caller.inputs.entrySet())) {
            final MethodInput now = in.getValue();
            if (!now.equals(e.seen.put(in.getKey(), now))) {
                grown |= give(n, e.call, now);
            }
        }
        return grown;
    }

    /** Adds an input; whether anything of it is new. */
    private boolean add(Node n, MethodInput given) {
        if (n.key.all() && !n.unknown && lacks(given, n.key.used())) {
            n.unknown = true;
            n.inputs.clear();
            n.inputs.put(MethodInput.NONE.classes(), MethodInput.NONE);
            return true;
        }
        if (n.unknown) {
            return false;
        }
        if ((n.merged || n.key.all()) && !n.inputs.isEmpty()) {
            final MethodInput one = n.inputs.values().iterator().next();
            final MethodInput all = one.or(given);
            if (all.equals(one)) {
                return false;
            }
            n.inputs.clear();
            n.inputs.put(all.classes(), all);
            return true;
        }
        final List<Set<String>> classes = given.classes();
        final MethodInput before = n.inputs.get(classes);
        final MethodInput all = before == null ? given : before.or(given);
        if (all.equals(before)) {
            return false;
        }
        n.inputs.put(classes, all);
        if (!n.key.all() && n.inputs.size() > limits.of(Limit.INPUTS_PER_METHOD)) {
            merge(n, n.inputs.size());
        }
        return true;
    }

    private static boolean lacks(MethodInput given, GivenOnes used) {
        boolean lacks = used.self() && given.self() == null;
        for (int p = 0; !lacks && p < AVal.MAX_PARAMS && used.params() >>> p != 0; p++) {
            lacks = (used.params() & 1L << p) != 0 && given.objects(p) == null;
        }
        return lacks;
    }

    private void merge(Node n, int count) {
        limits.reached(Limit.INPUTS_PER_METHOD, count, n.key.method());
        n.merged = true;
        n.limited = true;
        final MethodInput all = n.inputs.values().stream().reduce(MethodInput::or).orElseThrow();
        n.inputs.clear();
        n.inputs.put(all.classes(), all);
    }

    /** Adds what a call gives a method, its caller being given some objects itself; whether anything of it is new. */
    private boolean give(Node n, Call c, MethodInput outer) {
        final CallSite cs = c.call();
        final GivenOnes used = n.key.used();
        Map<String, Set<AVal.Alloc>> self = !used.self() || cs.isStatic() ? null : objects(n, c, cs.receiver(), outer);
        if (self != null && !self.isEmpty() && !cs.special) {
            // an object whose class overrides the method doesn't get here
            final Map<String, Set<AVal.Alloc>> running = new TreeMap<>();
            for (Map.Entry<String, Set<AVal.Alloc>> e : self.entrySet()) {
                if (calls.mayRun(Set.of(e.getKey()), n.key.method())) {
                    running.put(e.getKey(), e.getValue());
                }
            }
            if (running.isEmpty()) {
                return false;
            }
            self = running;
        }
        @SuppressWarnings("unchecked")
        final Map<String, Set<AVal.Alloc>>[] args = new Map[cs.args.length];
        boolean any = self == null && used.self() || self != null && !self.isEmpty();
        for (int p = 0; p < args.length && p < AVal.MAX_PARAMS; p++) {
            if ((used.params() & 1L << p) != 0) {
                args[p] = objects(n, c, cs.args[p], outer);
                any |= args[p] == null || !args[p].isEmpty();
            }
        }
        if (!any) {
            // only what a method nothing calls is given
            return add(n, MethodInput.nobody(n.key.method()));
        }
        if (n.key.all()) {
            return add(n, MethodInput.ofObjects(self, args));
        }
        self = self != null && self.isEmpty() ? null : self;
        long count = self == null ? 1 : self.size();
        for (int p = 0; p < args.length; p++) {
            if (args[p] != null && args[p].isEmpty()) {
                args[p] = null;
            }
            count = args[p] == null ? count : Math.min(Integer.MAX_VALUE, count * args[p].size());
        }
        if (count > limits.of(Limit.INPUTS_PER_METHOD)) {
            final boolean grown = add(n, MethodInput.ofObjects(self, args));
            if (!n.merged) {
                merge(n, (int) count);
            }
            return grown;
        }
        // each class apart
        List<MethodInput> each = List.of(MethodInput.ofObjects(null, args));
        each = apart(each, self, -1);
        for (int p = 0; p < args.length; p++) {
            each = apart(each, args[p], p);
        }
        boolean grown = false;
        for (MethodInput g : each) {
            grown |= add(n, g);
        }
        return grown;
    }

    private Map<String, Set<AVal.Alloc>> objects(Node n, Call c, AVal value, MethodInput outer) {
        return n.key.all() ? facts.eachOf(value, c.caller().method(), outer) : facts.objectsOf(value, outer);
    }

    /** MethodInputResolver with one class of an object each. */
    private static List<MethodInput> apart(List<MethodInput> inputs, Map<String, Set<AVal.Alloc>> objects, int param) {
        if (objects == null || objects.size() == 1 && param >= 0) {
            return inputs;
        }
        final List<MethodInput> result = new ArrayList<>(inputs.size() * objects.size());
        for (MethodInput in : inputs) {
            for (Map.Entry<String, Set<AVal.Alloc>> e : objects.entrySet()) {
                final Map<String, Set<AVal.Alloc>> one = Map.of(e.getKey(), e.getValue());
                if (param < 0) {
                    result.add(MethodInput.ofObjects(one, in.objects()));
                } else {
                    final List<Map<String, Set<AVal.Alloc>>> params = new ArrayList<>(in.objects());
                    params.set(param, one);
                    result.add(MethodInput.ofObjects(in.self(), params));
                }
            }
        }
        return result;
    }
}
