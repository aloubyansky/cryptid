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
 * <li>on {@code this} only, the one method that all classes of the program the object may be of
 * run;</li>
 * <li>any of the overrides, see {@link #overrides}.</li>
 * </ol>
 *
 * @param method the one method it runs, or {@code null}
 * @param types the classes the receiver is an object of, or {@code null} if not known or not looked at
 */
record Callee(String method, Set<String> types) {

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
            return new Callee(named, null);
        }
        final String inherited = models.inherited(named);
        if (inherited != null && (models.isExact(inherited) || call.special && models.isDispatchable(inherited))) {
            return new Callee(inherited, null);
        }
        final Set<String> types = isVirtual(call) ? heap.allocatedTypes(receiver) : null;
        if (types != null) {
            final String member = call.name + call.descriptor;
            final String same = same(types, t -> models.implementation(t, member));
            if (same != null && (models.isDispatchable(same) || models.isExact(same))) {
                return new Callee(same, types);
            }
        } else if (isVirtual(call) && isThis(receiver)) {
            final String only = models.onlyOnThis(call.method, named);
            if (only != null && models.hasClass(only.substring(0, only.indexOf('.')))) {
                return new Callee(only, null);
            }
        }
        return new Callee(null, types);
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

    /**
     * The methods a virtual call that isn't known to run one may run: those of the
     * receiver's classes, or of all classes if they aren't known.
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
