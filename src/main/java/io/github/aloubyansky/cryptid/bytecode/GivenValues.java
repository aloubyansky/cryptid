package io.github.aloubyansky.cryptid.bytecode;

import java.lang.constant.ClassDesc;
import java.lang.constant.MethodTypeDesc;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import io.github.aloubyansky.cryptid.bytecode.MethodInterpreter.GivenOnes;
import io.github.aloubyansky.cryptid.program.Calls;

/**
 * What an argument of a call may be, for the objects the callers of its method give: where a method
 * called on one of these decides it, the class of the object says which runs, and where a field of one
 * does, the object says what it holds. The method is interpreted for the objects callers give, as {@link
 * GivenObjects}, once for those of the same classes, and what's found is merged, so that one caller's
 * object never goes with what another's runs.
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
        if (site.index() < 0) {
            return alone;
        }
        final String method = site.method();
        final boolean ofAnyObject = alone.stored().stream().anyMatch(AVal.StoredParam::anyObject);
        final GivenOnes fields = ofAnyObject || alone.mayDifferByObject() ? analyzer.fieldsOf(method) : GivenOnes.NONE;
        if (fields.none() && !ofAnyObject && !mayTellMore(alone, analyzedClasses)) {
            return alone;
        }
        final GivenOnes used = used(analyzer.result(method)).or(fields);
        if (used.none()) {
            return alone;
        }
        final Collection<GivenObjects> inputs = whereAllKnown(inputs(method, used, 0, new HashSet<>()));
        if (inputs.size() == 1 && inputs.contains(GivenObjects.NONE)) {
            return alone;
        }
        AVal result = AVal.NONE;
        for (GivenObjects given : inputs.size() > MAX_INPUTS ? List.of(merged(inputs)) : inputs) {
            final AVal v = given.equals(GivenObjects.NONE) ? alone : valueGiven(analyzer, site, arg, given);
            if (v != null) {
                result = result.merge(v);
            }
        }
        // no input reaches the call: what's known of it without them stands
        return result == AVal.NONE ? alone : result;
    }

    /** The argument's value for an input, or {@code null} if the call isn't reached with it. */
    private static AVal valueGiven(Analyzer analyzer, CallSite site, int arg, GivenObjects given) {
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

    /** The objects given to a method that its calls into analyzed code are on, or pass on. */
    private GivenOnes used(Analyzer.MethodResult method) {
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
        return new GivenOnes(self, params == 0 ? 0 : params & objects(method.method()));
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
     * @return the inputs, {@link GivenObjects#NONE} among them if a call may give what isn't known
     */
    private Collection<GivenObjects> inputs(String method, GivenOnes used, int up, Set<String> below) {
        // by their classes: what's found is merged in the end, so which of a class's objects goes with
        // which of another's makes no difference, and there are as many inputs as classes, not objects
        final Map<String, GivenObjects> result = new LinkedHashMap<>();
        if (up == MAX_CALLS_UP || !below.add(method)) {
            add(GivenObjects.NONE, result);
            return result.values();
        }
        final List<Callers.Call> reaching = index.callsReaching(method);
        if (reaching.isEmpty() || calls.jdkMayCall(method)) {
            add(GivenObjects.NONE, result);
        }
        for (Callers.Call c : reaching) {
            if (c.analyzer() == null) {
                add(GivenObjects.NONE, result);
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
            final Collection<GivenObjects> outer = onThis || passed != 0
                    ? inputs(c.caller().method(), new GivenOnes(onThis, passed), up + 1, below)
                    : Set.of(GivenObjects.NONE);
            for (GivenObjects o : outer) {
                given(c, o, method, used, result);
            }
        }
        below.remove(method);
        return result.values();
    }

    private static void add(GivenObjects given, Map<String, GivenObjects> to) {
        to.merge(given.classes(), given, GivenObjects::or);
    }

    /** Adds what a call gives a method, its caller being given some objects itself. */
    private void given(Callers.Call c, GivenObjects outer, String method, GivenOnes used, Map<String, GivenObjects> to) {
        final CallSite cs = c.call();
        Map<String, Set<Integer>> self = !used.self() || cs.isStatic() ? null : c.analyzer().objectsOf(cs.receiver(), outer);
        if (self != null && !cs.special) {
            // an object whose class overrides the method doesn't get here
            final Map<String, Set<Integer>> running = new TreeMap<>();
            self.forEach((type, sites) -> {
                if (calls.mayRun(Set.of(type), method)) {
                    running.put(type, sites);
                }
            });
            if (running.isEmpty()) {
                return;
            }
            self = running;
        }
        @SuppressWarnings("unchecked")
        final Map<String, Set<Integer>>[] args = new Map[cs.args.length];
        for (int p = 0; p < args.length && p < AVal.MAX_PARAMS; p++) {
            if ((used.params() & 1L << p) != 0) {
                args[p] = c.analyzer().objectsOf(cs.args[p], outer);
            }
        }
        // each class apart, as long as they aren't too many
        List<GivenObjects> each = new ArrayList<>();
        each.add(GivenObjects.of(null, args));
        each = apart(each, self, -1);
        for (int p = 0; each != null && p < args.length; p++) {
            each = apart(each, args[p], p);
        }
        if (each == null) {
            add(GivenObjects.of(self, args), to);
        } else {
            each.forEach(g -> add(g, to));
        }
    }

    /** Inputs with one class of an object each, or {@code null} if they're too many. */
    private static List<GivenObjects> apart(List<GivenObjects> inputs, Map<String, Set<Integer>> objects, int param) {
        if (objects == null) {
            return inputs;
        }
        if (inputs.size() * objects.size() > MAX_INPUTS) {
            return null;
        }
        final List<GivenObjects> result = new ArrayList<>(inputs.size() * objects.size());
        for (GivenObjects in : inputs) {
            for (Map.Entry<String, Set<Integer>> e : objects.entrySet()) {
                final Map<String, Set<Integer>> one = Map.of(e.getKey(), e.getValue());
                if (param < 0) {
                    result.add(new GivenObjects(one, in.params()));
                } else {
                    final List<Map<String, Set<Integer>>> params = new ArrayList<>(in.params());
                    params.set(param, one);
                    result.add(new GivenObjects(in.self(), params));
                }
            }
        }
        return result;
    }

    /**
     * The inputs with the objects only where every call says which it gives. One that doesn't may give
     * any of the class, so what any of them holds is a value the argument may have: leaving out what those
     * known don't hold would leave out real ones, e.g. the rows of a table looked up by a key that isn't
     * known, given beside objects that are.
     */
    private static Collection<GivenObjects> whereAllKnown(Collection<GivenObjects> inputs) {
        boolean self = true;
        int params = 0;
        for (GivenObjects in : inputs) {
            self &= in.self() != null;
            params = Math.max(params, in.params().size());
        }
        boolean all = self;
        final boolean[] known = new boolean[params];
        for (int p = 0; p < params; p++) {
            known[p] = true;
            for (GivenObjects in : inputs) {
                known[p] &= in.param(p) != null;
            }
            all &= known[p];
        }
        if (all) {
            return inputs;
        }
        final List<GivenObjects> result = new ArrayList<>(inputs.size());
        for (GivenObjects in : inputs) {
            final List<Map<String, Set<Integer>>> of = new ArrayList<>(in.params().size());
            for (int p = 0; p < in.params().size(); p++) {
                of.add(known[p] ? in.param(p) : GivenObjects.ofAny(in.param(p)));
            }
            result.add(in == GivenObjects.NONE ? in : new GivenObjects(self ? in.self() : GivenObjects.ofAny(in.self()), of));
        }
        return result;
    }

    /** One input for several: an object may be any it is in one of them, if all say. */
    private static GivenObjects merged(Collection<GivenObjects> inputs) {
        GivenObjects result = null;
        for (GivenObjects in : inputs) {
            result = result == null ? in : result.or(in);
        }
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
