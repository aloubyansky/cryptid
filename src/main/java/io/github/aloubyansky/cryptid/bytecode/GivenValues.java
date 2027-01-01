package io.github.aloubyansky.cryptid.bytecode;

import java.lang.constant.ClassDesc;
import java.lang.constant.MethodTypeDesc;
import java.util.ArrayList;
import java.util.Collection;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.aloubyansky.cryptid.Limit;
import io.github.aloubyansky.cryptid.bytecode.MethodInterpreter.GivenOnes;
import io.github.aloubyansky.cryptid.program.Calls;

/**
 * What an argument of a call may be, for the objects the callers of its method give: where a method
 * called on one of these decides it, the class of the object says which runs, and where a field of one
 * does, the object says what it holds. The method is interpreted for the objects callers give, as {@link
 * MethodInput}, once for those of the same classes, and what's found is merged, so that one caller's
 * object never goes with what another's runs.
 *
 * <p>
 * Asked only where that may tell more, see {@link MethodInput#objectsMayTellMore}. A caller that doesn't know the object
 * leaves the value as it is without callers.
 */
final class GivenValues {

    private final Facts facts;
    private final LimitMeter limits;
    private final Calls calls;
    private final Set<String> analyzedClasses;
    /** What callers give, as of the last round. */
    private volatile MethodInputResolver inputs;

    GivenValues(Facts facts, Calls calls, Set<String> analyzedClasses) {
        this.facts = facts;
        this.limits = facts.limits();
        this.calls = calls;
        this.analyzedClasses = analyzedClasses;
        nextRound();
    }

    /** Forgets what callers give: what's interpreted since may give more. */
    void nextRound() {
        inputs = new MethodInputResolver(facts, calls);
    }

    /**
     * The objects a method is called on.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @return the sites creating them, by class, {@link MethodInput#ANY} where not known; empty if nothing calls
     *         it on any; {@code null} if their classes aren't known
     */
    Map<String, Set<AVal.Alloc>> objectsOfThis(String method) {
        return inputs.objectsOfThis(method);
    }

    /**
     * The value of an argument.
     *
     * @param site the call
     * @param arg the argument's index
     * @param gaps receives the limits that made it less precise
     * @return its value for what callers give, or as the method alone has it
     */
    AVal value(CallSite site, int arg, Gaps gaps) {
        final AVal alone = site.args()[arg];
        if (site.index() < 0) {
            return alone;
        }
        final String method = site.method();
        final boolean ofAnyObject = alone.stored().stream().anyMatch(AVal.StoredParam::anyObject);
        final GivenOnes fields = ofAnyObject || alone.mayDifferByObject() ? facts.fieldsOf(method) : GivenOnes.NONE;
        if (fields.none() && !ofAnyObject && !MethodInput.objectsMayTellMore(alone, analyzedClasses::contains)) {
            return alone;
        }
        final GivenOnes used = used(facts.result(method)).or(fields);
        if (used.none()) {
            return alone;
        }
        final Set<Limit> reached = EnumSet.noneOf(Limit.class);
        final MethodInputResolver.Inputs found = this.inputs.inputsOf(method, used);
        if (found.limited()) {
            reached.add(Limit.INPUTS_PER_METHOD);
        }
        final Collection<MethodInput> inputs = whereAllKnown(found.inputs());
        if (inputs.size() == 1 && inputs.contains(MethodInput.NONE)) {
            return limited(alone, reached, gaps);
        }
        AVal result = AVal.NONE;
        for (MethodInput given : inputs) {
            final AVal v = given.equals(MethodInput.NONE) ? alone : valueGiven(site, arg, given, reached);
            if (v != null) {
                result = result.merge(v, limits);
            }
        }
        // no input reaches the call: what's known of it without them stands
        return limited(result == AVal.NONE ? alone : result, reached, gaps);
    }

    /** A value, its limits added to the gaps; not if it's one name, which more precision wouldn't change. */
    private static AVal limited(AVal value, Set<Limit> reached, Gaps gaps) {
        if (!reached.isEmpty() && (value.consts().size() != 1 || value.completeness() != AVal.Completeness.EXACT)) {
            gaps.limited(reached);
        }
        return value;
    }

    /** The argument's value for an input, or {@code null} if the call isn't reached with it. */
    private AVal valueGiven(CallSite site, int arg, MethodInput given, Set<Limit> reached) {
        final List<CallSite> found = facts.callsGiven(site.method(), given, reached);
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
    private GivenOnes used(MethodResult method) {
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
     * The inputs with the objects only where every call says which it gives. One that doesn't may give
     * any of the class, so what any of them holds is a value the argument may have: leaving out what those
     * known don't hold would leave out real ones, e.g. the rows of a table looked up by a key that isn't
     * known, given beside objects that are.
     */
    private static Collection<MethodInput> whereAllKnown(Collection<MethodInput> inputs) {
        boolean self = true;
        int params = 0;
        for (MethodInput in : inputs) {
            self &= in.self() != null;
            params = Math.max(params, in.objects().size());
        }
        boolean all = self;
        final boolean[] known = new boolean[params];
        for (int p = 0; p < params; p++) {
            known[p] = true;
            for (MethodInput in : inputs) {
                known[p] &= in.objects(p) != null;
            }
            all &= known[p];
        }
        if (all) {
            return inputs;
        }
        final List<MethodInput> result = new ArrayList<>(inputs.size());
        for (MethodInput in : inputs) {
            final List<Map<String, Set<AVal.Alloc>>> of = new ArrayList<>(in.objects().size());
            for (int p = 0; p < in.objects().size(); p++) {
                of.add(known[p] ? in.objects(p) : MethodInput.ofAny(in.objects(p)));
            }
            result.add(
                    in == MethodInput.NONE ? in : MethodInput.ofObjects(self ? in.self() : MethodInput.ofAny(in.self()), of));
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
