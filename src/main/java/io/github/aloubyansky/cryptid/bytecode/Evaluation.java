package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import io.github.aloubyansky.cryptid.Limit;

/**
 * What an argument of a call is for what a caller gives: the caller's constants are passed down
 * every way from it to the call, each method on the way interpreted with what it's given, once for
 * the same.
 */
final class Evaluation {

    /**
     * What the argument is.
     *
     * @param consts the constants
     * @param open whether it may also be other than them
     */
    record Result(Set<Object> consts, boolean open) {
    }

    /** What a method the callers' walk went up from is given. */
    private record Given(CallerWalk.Reached method, List<Object> input) {
    }

    private final Facts facts;
    private final CallSite call;
    private final int arg;
    private final Set<Limit> limits = EnumSet.noneOf(Limit.class);

    /**
     * @param facts interprets the methods
     * @param call the call
     * @param arg the argument's index
     */
    Evaluation(Facts facts, CallSite call, int arg) {
        this.facts = facts;
        this.call = call;
        this.arg = arg;
    }

    /** The limits that made what was evaluated so far less precise. */
    Set<Limit> limits() {
        return limits;
    }

    /**
     * Evaluates the argument for what a caller gives.
     *
     * @param top the caller's call site
     * @param of the method it calls, with the parameters followed and the ways down from it
     * @return the constants, or {@code null} if not evaluated: a caller or a call on the way passes
     *         more than constants, a method can't be interpreted, or there are too many inputs
     */
    Result of(Site top, CallerWalk.Reached of) {
        final List<List<Object>> given = facts.inputs(top, of.params(), limits);
        if (given == null) {
            return null;
        }
        final Deque<Given> todo = new ArrayDeque<>();
        final Set<Given> seen = new HashSet<>();
        for (List<Object> input : given) {
            add(new Given(of, input), seen, todo);
        }
        final Set<Object> consts = new LinkedHashSet<>();
        boolean open = false;
        boolean reached = false;
        while (!todo.isEmpty()) {
            if (seen.size() > facts.limits().of(Limit.INPUTS_PER_CALLER)) {
                facts.limits().reached(Limit.INPUTS_PER_CALLER, seen.size(), call.method());
                limits.add(Limit.INPUTS_PER_CALLER);
                return null;
            }
            final Given g = todo.poll();
            if (g.method().below() == null) {
                // the call's own method: it may have ways down, too, calling itself
                final List<CallSite> calls = facts.callsGiven(call.method(), MethodInput.ofConstants(g.input()), limits);
                if (calls == null) {
                    return null;
                }
                final CallSite cs = at(calls, call.index);
                if (cs != null) {
                    final AVal v = cs.args[arg];
                    reached = true;
                    consts.addAll(v.consts());
                    open |= v.completeness() != AVal.Completeness.EXACT || v.params() != 0 || !v.stored().isEmpty();
                }
            }
            for (CallerWalk.Way way : g.method().ways()) {
                if (way.via().index() < 0) {
                    return null;
                }
                final List<CallSite> calls = facts.callsGiven(way.via().callerMethod(),
                        way.stored() ? MethodInput.ofFields(g.method().method(), g.input())
                                : MethodInput.ofConstants(g.input()),
                        limits);
                if (calls == null) {
                    return null;
                }
                final CallSite cs = at(calls, way.via().index());
                if (cs == null) {
                    // not reached with these constants
                    continue;
                }
                final List<List<Object>> next = facts.inputs(cs, way.to().params(), limits);
                if (next == null) {
                    return null;
                }
                for (List<Object> input : next) {
                    add(new Given(way.to(), input), seen, todo);
                }
            }
        }
        // not evaluated to constants: what the analysis found stands
        return reached && consts.isEmpty() && open ? null : new Result(consts, open);
    }

    private static void add(Given given, Set<Given> seen, Deque<Given> todo) {
        if (seen.add(given)) {
            todo.add(given);
        }
    }

    private static CallSite at(List<CallSite> calls, int index) {
        for (CallSite cs : calls) {
            if (cs.index == index) {
                return cs;
            }
        }
        return null;
    }
}
