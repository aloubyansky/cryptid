package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * What an argument of a call is for what a caller gives: the caller's constants are passed down
 * every way from it to the call, each method on the way interpreted with what it's given, once for
 * the same.
 */
final class Evaluation {

    /** The inputs the methods on the ways down are interpreted for, for one caller; with more, it isn't evaluated. */
    private static final int MAX_INPUTS = 256;

    /**
     * What the argument is.
     *
     * @param consts the constants
     * @param open whether it may also be other than them
     */
    record Result(Set<Object> consts, boolean open) {
    }

    /** What a method the callers' walk went up from is given. */
    private record Given(Callers.Walk.Reached method, List<Object> input) {
    }

    private final DemandCallIndex index;
    private final String artifact;
    private final CallSite call;
    private final int arg;

    /**
     * @param index interprets the methods
     * @param artifact the path of the artifact the call is in
     * @param call the call
     * @param arg the argument's index
     */
    Evaluation(DemandCallIndex index, String artifact, CallSite call, int arg) {
        this.index = index;
        this.artifact = artifact;
        this.call = call;
        this.arg = arg;
    }

    /**
     * Evaluates the argument for what a caller gives.
     *
     * @param top the caller's call site
     * @param of the method it calls, with the parameters followed and the ways down from it
     * @return the constants, or {@code null} if not evaluated: a caller or a call on the way passes
     *         more than constants, a method can't be interpreted, or there are too many inputs
     */
    Result of(Callers.Site top, Callers.Walk.Reached of) {
        final List<List<Object>> given = index.inputs(top, of.params());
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
            if (seen.size() > MAX_INPUTS) {
                return null;
            }
            final Given g = todo.poll();
            if (g.method().below() == null) {
                // the call's own method: it may have ways down, too, calling itself
                final List<CallSite> calls = index.callsGiven(artifact, call.method(), MethodInput.ofParams(g.input()));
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
            for (Callers.Walk.Way way : g.method().ways()) {
                final String in = index.pathOf(way.via());
                if (in == null || way.via().index() < 0) {
                    return null;
                }
                final List<CallSite> calls = index.callsGiven(in, way.via().callerMethod(),
                        way.stored() ? MethodInput.ofFields(g.method().method(), g.input()) : MethodInput.ofParams(g.input()));
                if (calls == null) {
                    return null;
                }
                final CallSite cs = at(calls, way.via().index());
                if (cs == null) {
                    // not reached with these constants
                    continue;
                }
                final List<List<Object>> next = index.inputs(in, cs, way.to().params());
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
