package io.github.aloubyansky.cryptid.bytecode;

import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.UnaryOperator;

import io.github.aloubyansky.cryptid.program.JarModels;

/**
 * What a call in interpreted code runs, as far as its receiver says: the one place the interpreter
 * decides whose result a call has. Tried in this order:
 * <ol>
 * <li>the method named, or the one the class named inherits, if no other can run: it can't be
 * overridden, or it's called as {@code super.m()};</li>
 * <li>the one method all classes the receiver is an object of run;</li>
 * <li>the method named, of another artifact;</li>
 * <li>on {@code this} only, the one method that all classes of the program the object may be of
 * run;</li>
 * <li>any of the JAR's overrides, see {@link #overrides}.</li>
 * </ol>
 *
 * @param here the one method of the JAR it runs, or {@code null}
 * @param elsewhere the method of another artifact it runs, or names if the JAR doesn't have the
 *        class, or {@code null}
 * @param found whether {@code elsewhere} is known to be what runs, not only what the call names
 * @param types the classes the receiver is an object of, or {@code null} if not known or not looked at
 */
record Callee(String here, String elsewhere, boolean found, Set<String> types) {

    /**
     * Finds what a call runs.
     *
     * @param reads what's known so far
     * @param call the call
     * @param named the method it names, {@code owner.name+descriptor}
     * @param receiver what it's called on, on the path looked at
     * @return what it runs
     */
    static Callee of(Reads reads, HeapView heap, CallSite call, String named, AVal receiver) {
        final JarModels models = reads.models();
        if (models.isExact(named)) {
            return new Callee(named, null, false, null);
        }
        final boolean special = call.special;
        final String inherited = models.inherited(named);
        if (inherited != null) {
            if (models.isExact(inherited) || special && models.isDispatchable(inherited)) {
                return new Callee(inherited, null, false, null);
            }
        } else {
            final String elsewhere = reads.externalReturns().inheritedTarget(named, special);
            if (elsewhere != null) {
                return new Callee(null, elsewhere, true, null);
            }
        }
        final Set<String> types = isVirtual(call) ? heap.allocatedTypes(receiver) : null;
        if (types != null) {
            final String member = call.name + call.descriptor;
            final String here = same(types, t -> models.implementation(t, member));
            if (here != null && (models.isDispatchable(here) || models.isExact(here))) {
                return new Callee(here, null, false, types);
            }
            final String elsewhere = same(types, t -> reads.externalReturns().dispatchTarget(t, member));
            if (elsewhere != null) {
                return new Callee(null, elsewhere, true, types);
            }
        }
        if (types == null && isVirtual(call) && isThis(receiver)) {
            final String only = models.onlyOnThis(call.method, named);
            if (only != null) {
                return models.hasClass(only.substring(0, only.indexOf('.'))) ? new Callee(only, null, false, null)
                        : new Callee(null, only, true, null);
            }
        }
        return new Callee(null, models.hasClass(call.owner) ? null : named, false, types);
    }

    /**
     * The one method of the JAR a call of a settled interpretation runs, by the same rules, whether it
     * returns something or not.
     *
     * @param models the JAR's classes
     * @param call the call
     * @param named the method it names, {@code owner.name+descriptor}
     * @return the method, or {@code null} if it isn't known, or another artifact's
     */
    static String inJar(JarModels models, CallSite call, String named) {
        final String inherited = models.inherited(named);
        if (inherited != null && (models.isExact(inherited) || call.special)) {
            return inherited;
        }
        if (call.receiverTypes != null) {
            final String member = call.name + call.descriptor;
            return same(call.receiverTypes, t -> models.implementation(t, member));
        }
        return isVirtual(call) ? models.only(named) : null;
    }

    /** Whether a value is the method's receiver and nothing else. */
    private static boolean isThis(AVal receiver) {
        return receiver.mayBeThis() && receiver.objects().size() == 1 && receiver.params() == 0;
    }

    /** Whether a call runs a method by its receiver's class. */
    static boolean isVirtual(CallSite call) {
        return !call.special && !call.isStatic;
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
    ExternalReturns.Summary summary(Reads reads) {
        return elsewhere == null ? null : found ? reads.externalDispatched(elsewhere) : reads.externalReturned(elsewhere);
    }

    /**
     * The methods of the JAR a virtual call that isn't known to run one may run: those of the
     * receiver's classes, or of all the JAR's classes if they aren't known.
     *
     * @param reads what's known so far
     * @param call the call
     * @param named the method it names
     * @return the methods, or {@code null} if none is known
     */
    JarModels.Overrides overrides(Reads reads, CallSite call, String named) {
        if (!isVirtual(call)) {
            return null;
        }
        final JarModels models = reads.models();
        final JarModels.Overrides all = models.overrides(named);
        if (all == null || types == null) {
            return all;
        }
        final String member = call.name + call.descriptor;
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
