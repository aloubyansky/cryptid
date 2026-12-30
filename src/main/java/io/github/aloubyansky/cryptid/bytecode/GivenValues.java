package io.github.aloubyansky.cryptid.bytecode;

import java.lang.constant.ClassDesc;
import java.lang.constant.MethodTypeDesc;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import io.github.aloubyansky.cryptid.program.Calls;

/**
 * What an argument of a call may be, for the objects the callers of its method give: where a method
 * called on one of these decides it, the class of the object says which runs. The method is
 * interpreted for the classes each caller gives, as {@link GivenClasses}, and what's found is merged,
 * so that one caller's object never goes with what another's runs.
 *
 * <p>
 * Asked only where that may tell more, see {@link #mayTellMore}. A caller that doesn't know the object
 * leaves the value as it is without callers.
 */
final class GivenValues {

    /** The inputs a method is interpreted for one by one; with more, once for all their classes. */
    static final int MAX_INPUTS = 16;
    /** The calls up an object is followed to where its class is known. */
    static final int MAX_CALLS_UP = 3;

    private final DemandCallIndex index;
    private final Calls calls;
    private final Set<String> analyzedClasses;

    GivenValues(DemandCallIndex index, Calls calls, Set<String> analyzedClasses) {
        this.index = index;
        this.calls = calls;
        this.analyzedClasses = analyzedClasses;
    }

    /**
     * The value of an argument.
     *
     * @param analyzer the analysis of the artifact the call is in
     * @param site the call
     * @param arg the argument's index
     * @return its value for what callers give, or as the method alone has it
     */
    AVal value(Analyzer analyzer, CallSite site, int arg) {
        final AVal alone = site.args()[arg];
        if (site.index() < 0 || !mayTellMore(alone, analyzedClasses)) {
            return alone;
        }
        final String method = site.method();
        final Used used = used(analyzer.result(method));
        if (!used.self() && used.params() == 0) {
            return alone;
        }
        final Set<GivenClasses> inputs = inputs(method, used, 0, new HashSet<>());
        if (inputs.size() == 1 && inputs.contains(GivenClasses.NONE)) {
            return alone;
        }
        AVal result = AVal.NONE;
        for (GivenClasses given : inputs.size() > MAX_INPUTS ? List.of(merged(inputs)) : inputs) {
            final AVal v = given.equals(GivenClasses.NONE) ? alone : valueGiven(analyzer, site, arg, given);
            if (v != null) {
                result = result.merge(v);
            }
        }
        // no input reaches the call: what's known of it without them stands
        return result == AVal.NONE ? alone : result;
    }

    /** The argument's value for an input, or {@code null} if the call isn't reached with it. */
    private static AVal valueGiven(Analyzer analyzer, CallSite site, int arg, GivenClasses given) {
        final List<CallSite> found = analyzer.callsGiven(site.method(), given);
        if (found == null) {
            return site.args()[arg];
        }
        for (CallSite cs : found) {
            if (cs.index == site.index) {
                return cs.args[arg];
            }
        }
        return null;
    }

    /**
     * The objects given to a method that its calls into analyzed code are on, or pass on.
     *
     * @param self whether {@code this} is one
     * @param params the parameters that are, one bit each
     */
    private record Used(boolean self, long params) {
    }

    private Used used(Analyzer.MethodResult method) {
        boolean self = false;
        long params = 0;
        for (CallSite cs : method == null ? List.<CallSite> of() : method.calls()) {
            // what's asked about comes from what a call returns
            if (cs.descriptor.endsWith(")V") || !analyzedClasses.contains(cs.owner)) {
                continue;
            }
            self |= !cs.isStatic && cs.receiver.mayBeThis();
            params |= cs.isStatic ? 0 : cs.receiver.params();
            for (AVal a : cs.args) {
                self |= a.mayBeThis();
                params |= a.params();
            }
        }
        return new Used(self, params == 0 ? 0 : params & objects(method.method()));
    }

    /**
     * Whether the classes of objects given may tell more of a value: something of it isn't known
     * because of a call into analyzed code, or it's one of several constants, e.g. those of a getter's
     * overrides.
     */
    static boolean mayTellMore(AVal value, Set<String> analyzedClasses) {
        if (value.consts().size() > 1) {
            return true;
        }
        if (value.completeness() == AVal.Completeness.EXACT) {
            return false;
        }
        for (AVal.Unknown u : value.causes()) {
            if (u.detail() != null && (u.kind() == AVal.Cause.CALL || u.kind() == AVal.Cause.LIMIT)) {
                // a call's is owner.name, a limit's says of what, then owner.name+descriptor
                final int from = u.detail().lastIndexOf(' ') + 1;
                final int to = u.detail().indexOf('.', from);
                if (to > 0 && analyzedClasses.contains(u.detail().substring(from, to))) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * What the calls reaching a method give it, each with the classes of one object per parameter.
     *
     * @param used the objects that matter
     * @param up the calls gone up already
     * @param below the methods gone up from, to end a recursion
     * @return the inputs, {@link GivenClasses#NONE} among them if a call may give what isn't known
     */
    private Set<GivenClasses> inputs(String method, Used used, int up, Set<String> below) {
        final Set<GivenClasses> result = new LinkedHashSet<>();
        if (up == MAX_CALLS_UP || !below.add(method)) {
            result.add(GivenClasses.NONE);
            return result;
        }
        final List<Callers.Call> reaching = index.callsReaching(method);
        if (reaching.isEmpty() || calls.jdkMayCall(method)) {
            result.add(GivenClasses.NONE);
        }
        for (Callers.Call c : reaching) {
            if (c.analyzer() == null) {
                result.add(GivenClasses.NONE);
                continue;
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
            // an object the caller is given itself: as its callers give it
            final Set<GivenClasses> outer = onThis || passed != 0
                    ? inputs(c.caller().method(), new Used(onThis, passed), up + 1, below)
                    : Set.of(GivenClasses.NONE);
            for (GivenClasses o : outer) {
                given(c, o, method, used, result);
            }
        }
        below.remove(method);
        return result;
    }

    /** Adds what a call gives a method, its caller being given some classes itself. */
    private void given(Callers.Call c, GivenClasses outer, String method, Used used, Set<GivenClasses> to) {
        final CallSite cs = c.call();
        Set<String> self = !used.self() || cs.isStatic() ? null : c.analyzer().classesOf(cs.receiver(), outer);
        if (self != null && !cs.special) {
            // an object whose class overrides the method doesn't get here
            final Set<String> running = new LinkedHashSet<>();
            for (String type : self) {
                if (calls.mayRun(Set.of(type), method)) {
                    running.add(type);
                }
            }
            if (running.isEmpty()) {
                return;
            }
            self = running;
        }
        @SuppressWarnings("unchecked")
        final Set<String>[] args = new Set[cs.args.length];
        for (int p = 0; p < args.length && p < AVal.MAX_PARAMS; p++) {
            if ((used.params() & 1L << p) != 0) {
                args[p] = c.analyzer().classesOf(cs.args[p], outer);
            }
        }
        // each object apart, as long as they aren't too many
        List<GivenClasses> each = new ArrayList<>();
        each.add(GivenClasses.of(null, args));
        each = apart(each, self, -1);
        for (int p = 0; each != null && p < args.length; p++) {
            each = apart(each, args[p], p);
        }
        if (each == null) {
            to.add(GivenClasses.of(self, args));
        } else {
            to.addAll(each);
        }
    }

    /** Inputs with one class of an object each, or {@code null} if they're too many. */
    private static List<GivenClasses> apart(List<GivenClasses> inputs, Set<String> classes, int param) {
        if (classes == null) {
            return inputs;
        }
        if (inputs.size() * classes.size() > MAX_INPUTS) {
            return null;
        }
        final List<GivenClasses> result = new ArrayList<>(inputs.size() * classes.size());
        for (GivenClasses in : inputs) {
            for (String type : classes) {
                if (param < 0) {
                    result.add(new GivenClasses(Set.of(type), in.params()));
                } else {
                    final List<Set<String>> params = new ArrayList<>(in.params());
                    params.set(param, Set.of(type));
                    result.add(new GivenClasses(in.self(), params));
                }
            }
        }
        return result;
    }

    /** One input for several: an object may be of the classes it is in any, if all say. */
    private static GivenClasses merged(Set<GivenClasses> inputs) {
        Set<String> self = new LinkedHashSet<>();
        List<Set<String>> params = null;
        for (GivenClasses in : inputs) {
            self = union(self, in.self());
            if (params == null) {
                params = new ArrayList<>(in.params());
            } else {
                for (int p = 0; p < params.size(); p++) {
                    params.set(p, union(params.get(p), in.param(p)));
                }
            }
        }
        return new GivenClasses(self, params);
    }

    private static Set<String> union(Set<String> a, Set<String> b) {
        if (a == null || b == null) {
            return null;
        }
        final Set<String> result = new LinkedHashSet<>(a);
        result.addAll(b);
        return result;
    }

    /** The parameters of a method objects with methods of their own are passed for, one bit each. */
    private static long objects(String method) {
        long result = 0;
        final List<ClassDesc> types = MethodTypeDesc.ofDescriptor(method.substring(method.indexOf('('))).parameterList();
        for (int p = 0; p < types.size() && p < AVal.MAX_PARAMS; p++) {
            final ClassDesc t = types.get(p);
            if (t.isClassOrInterface() && !t.descriptorString().equals("Ljava/lang/String;")) {
                result |= 1L << p;
            }
        }
        return result;
    }
}
