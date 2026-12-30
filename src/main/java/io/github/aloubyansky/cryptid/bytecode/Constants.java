package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * The constants a caller gives, for interpreting a method with them: conditions on them decide
 * which side of a branch runs. Such an interpretation is its caller's only, so what it stores isn't
 * applied and what its calls give isn't published.
 *
 * @param params per parameter of the method, its constant, or {@code null} to leave it a parameter;
 *        {@code null} for none
 * @param storedIn the method whose parameters fields the method reads were stored from, e.g. a
 *        constructor, or {@code null}
 * @param stored per parameter of {@code storedIn}, its constant, or {@code null}
 */
record Constants(Object[] params, String storedIn, Object[] stored) {

    /** Constants for a method's own parameters. */
    static Constants ofParams(Object[] params) {
        return new Constants(params, null, null);
    }

    /** What a method called with constants is given: these, and the same for fields. */
    Constants forCallee(Object[] params) {
        return new Constants(params, storedIn, stored);
    }

    /** A parameter's constant, or {@code null}. */
    Object param(int index) {
        return params != null && index < params.length ? params[index] : null;
    }

    /** A value read from a field or returned, with the constants in place of the parameters stored. */
    AVal bind(AVal v) {
        if (storedIn == null || v.stored().isEmpty()) {
            return v;
        }
        Set<Object> consts = null;
        final List<AVal.StoredParam> rest = new ArrayList<>();
        for (AVal.StoredParam sp : v.stored()) {
            final Object c = sp.method().equals(storedIn) && sp.index() < stored.length ? stored[sp.index()] : null;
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

    /** Tells interpretations of a method with different constants apart. */
    String key() {
        return Arrays.toString(params) + (storedIn == null ? "" : storedIn + Arrays.toString(stored));
    }
}
