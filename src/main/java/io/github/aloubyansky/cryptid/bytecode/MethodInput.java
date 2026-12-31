package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * What a method is given, as far as a question depends on it, for interpreting it with that:
 * conditions on it decide which side of a branch runs, and names are put together from it. Calls
 * giving the same share one. Such an interpretation is for those calls only, so what it stores isn't
 * applied and what its calls give isn't published.
 *
 * <p>
 * These are constants; objects are given as {@link GivenObjects} still (see "What a method is given"
 * in {@code docs/design-modelling.md}).
 *
 * @param params per parameter of the method, its constant, or {@code null} to leave it a parameter;
 *        empty for none
 * @param storedIn the method whose parameters fields the method reads were stored from, e.g. a
 *        constructor, or {@code null}
 * @param stored per parameter of {@code storedIn}, its constant, or {@code null}; empty for none
 */
record MethodInput(List<Object> params, String storedIn, List<Object> stored) {

    /** Constants for a method's own parameters. */
    static MethodInput ofParams(List<Object> params) {
        return new MethodInput(params, null, List.of());
    }

    /** Constants for the fields a method reads, stored from another's parameters. */
    static MethodInput ofFields(String storedIn, List<Object> stored) {
        return new MethodInput(List.of(), storedIn, stored);
    }

    /** What a method called with constants is given: these, and the same for fields. */
    MethodInput forCallee(List<Object> params) {
        return new MethodInput(params, storedIn, stored);
    }

    /** A parameter's constant, or {@code null}. */
    Object param(int index) {
        return index < params.size() ? params.get(index) : null;
    }

    /** A value read from a field or returned, with the constants in place of the parameters stored. */
    AVal bind(AVal v) {
        if (storedIn == null || v.stored().isEmpty()) {
            return v;
        }
        Set<Object> consts = null;
        final List<AVal.StoredParam> rest = new ArrayList<>();
        for (AVal.StoredParam sp : v.stored()) {
            final Object c = sp.method().equals(storedIn) && sp.index() < stored.size() ? stored.get(sp.index()) : null;
            if (c == null) {
                rest.add(sp);
            } else {
                if (consts == null) {
                    consts = new HashSet<>(v.consts());
                }
                consts.add(c);
            }
        }
        return consts == null ? v
                : new AVal(OrderedSet.copyOf(consts, AVal.ORDER), v.completeness(), v.params(), AVal.ordered(rest),
                        v.objects(), v.selectors(), v.causes());
    }
}
