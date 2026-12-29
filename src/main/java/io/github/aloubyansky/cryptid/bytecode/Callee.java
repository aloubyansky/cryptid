package io.github.aloubyansky.cryptid.bytecode;

import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.UnaryOperator;

import io.github.aloubyansky.cryptid.program.JarModels;
import io.smallrye.classfile.Opcode;
import io.smallrye.classfile.instruction.InvokeInstruction;

/**
 * What a call in interpreted code runs, as far as its receiver says: the one place the interpreter
 * decides whose result a call has. Tried in this order:
 * <ol>
 * <li>one method of the JAR: the one named, if it can't be overridden, or the one all classes the
 * receiver is an object of run;</li>
 * <li>one method of another artifact, by the receiver's classes, or else the one named;</li>
 * <li>any of the JAR's overrides, see {@link #overrides}.</li>
 * </ol>
 *
 * @param here the one method of the JAR it runs, or {@code null}
 * @param elsewhere the method of another artifact it runs, or names if the JAR doesn't have the
 *        class, or {@code null}
 * @param byReceiver whether {@code elsewhere} is what the receiver's classes run
 * @param types the classes the receiver is an object of, or {@code null} if not known or not looked at
 */
record Callee(String here, String elsewhere, boolean byReceiver, Set<String> types) {

    /**
     * Finds what a call runs.
     *
     * @param env the calling method's environment
     * @param call the call
     * @param named the method it names, {@code owner.name+descriptor}
     * @param receiver what it's called on
     * @return what it runs
     */
    static Callee of(MethodEnv env, InvokeInstruction call, String named, AVal receiver) {
        final JarModels models = env.models();
        if (models.isExact(named)) {
            return new Callee(named, null, false, null);
        }
        final Set<String> types = isVirtual(call) ? env.heap().allocatedTypes(receiver) : null;
        if (types != null) {
            final String member = call.name().stringValue() + call.type().stringValue();
            final String here = same(types, t -> models.implementation(t, member));
            if (here != null && (models.isDispatchable(here) || models.isExact(here))) {
                return new Callee(here, null, false, types);
            }
            final String elsewhere = same(types, t -> env.externalReturns().dispatchTarget(t, member));
            if (elsewhere != null) {
                return new Callee(null, elsewhere, true, types);
            }
        }
        return new Callee(null, models.hasClass(call.owner().asInternalName()) ? null : named, false, types);
    }

    private static boolean isVirtual(InvokeInstruction call) {
        return call.opcode() == Opcode.INVOKEVIRTUAL || call.opcode() == Opcode.INVOKEINTERFACE;
    }

    /** The method all classes run, or {@code null} if one runs none known or they run several. */
    private static String same(Set<String> types, UnaryOperator<String> implementation) {
        String result = null;
        for (String type : types) {
            final String m = implementation.apply(type);
            if (m == null || (result != null && !result.equals(m))) {
                return null;
            }
            result = m;
        }
        return result;
    }

    /** The summary of the method of another artifact, or {@code null} if there's none to have. */
    ExternalReturns.Summary summary(MethodEnv env) {
        return elsewhere == null ? null : byReceiver ? env.externalDispatched(elsewhere) : env.externalReturned(elsewhere);
    }

    /**
     * The methods of the JAR a virtual call that isn't known to run one may run: those of the
     * receiver's classes, or of all the JAR's classes if they aren't known.
     *
     * @param env the calling method's environment
     * @param call the call
     * @param named the method it names
     * @return the methods, or {@code null} if none is known
     */
    JarModels.Overrides overrides(MethodEnv env, InvokeInstruction call, String named) {
        if (!isVirtual(call)) {
            return null;
        }
        final JarModels models = env.models();
        final JarModels.Overrides all = models.overrides(named);
        if (all == null || types == null) {
            return all;
        }
        final String member = call.name().stringValue() + call.type().stringValue();
        final Set<String> methods = new TreeSet<>();
        boolean complete = true;
        for (String type : types) {
            final String m = models.implementation(type, member);
            if (m != null && models.isLeaf(m)) {
                methods.add(m);
            } else {
                complete = false;
            }
        }
        return methods.isEmpty() ? null : new JarModels.Overrides(List.copyOf(methods), complete);
    }
}
