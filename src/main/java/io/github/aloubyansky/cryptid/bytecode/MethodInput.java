package io.github.aloubyansky.cryptid.bytecode;

import java.lang.constant.MethodTypeDesc;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Predicate;

/**
 * What a method is given, {@code this} and arguments, as far as a question depends on it, for interpreting it
 * with that. Constants decide which side of a branch runs, and names are put together from them; of
 * objects, the classes decide which methods calls on them run, and the objects what their fields hold, as at run
 * time. Calls giving the same share one. Such an interpretation is for those calls only, so what it
 * stores isn't applied and what its calls give isn't published.
 *
 * <p>
 * Objects are given as the classes they are of, internal names, each with the objects of the class, or {@link
 * #ANY} if not all of these are known; {@code null} if not all classes are known.
 *
 * @param self the objects {@code this} is
 * @param objects per parameter, the objects passed; empty for none known
 * @param constants per parameter, its constant, or {@code null} to leave it a parameter; empty for none
 * @param storedIn the method whose parameters fields the method reads were stored from, e.g. a
 *        constructor, or {@code null}
 * @param stored per parameter of {@code storedIn}, its constant, or {@code null}; empty for none
 */
record MethodInput(Map<String, Set<AVal.Alloc>> self, List<Map<String, Set<AVal.Alloc>>> objects, List<Object> constants,
        String storedIn, List<Object> stored) {

    /** In place of the objects of a class: they may be any. */
    static final Set<AVal.Alloc> ANY = Set.of();

    /** Of a call nothing is known about, and what a method is interpreted with for all its callers. */
    static final MethodInput NONE = new MethodInput(null, List.of(), List.of(), null, List.of());

    /** Constants for a method's own parameters. */
    static MethodInput ofConstants(List<Object> constants) {
        return new MethodInput(null, List.of(), constants, null, List.of());
    }

    /** Constants for the fields a method reads, stored from another's parameters. */
    static MethodInput ofFields(String storedIn, List<Object> stored) {
        return new MethodInput(null, List.of(), List.of(), storedIn, stored);
    }

    /** Objects given, {@link #NONE} if none are known. */
    static MethodInput ofObjects(Map<String, Set<AVal.Alloc>> self, List<Map<String, Set<AVal.Alloc>>> objects) {
        boolean any = self != null;
        for (Map<String, Set<AVal.Alloc>> p : objects) {
            any |= p != null;
        }
        return any ? new MethodInput(self, objects, List.of(), null, List.of()) : NONE;
    }

    /** As {@link #ofObjects(Map, List)}. */
    static MethodInput ofObjects(Map<String, Set<AVal.Alloc>> self, Map<String, Set<AVal.Alloc>>[] objects) {
        return ofObjects(self, Arrays.asList(objects));
    }

    /** What a method nothing calls is given: no object at all, for {@code this} and each parameter. */
    static MethodInput nobody(String method) {
        final int params = MethodTypeDesc.ofDescriptor(method.substring(method.indexOf('('))).parameterCount();
        return ofObjects(Map.of(), Collections.nCopies(params, Map.of()));
    }

    /** Whether it's {@link #nobody}'s. */
    boolean isNobodys() {
        return self != null && self.isEmpty();
    }

    /** Whether some constant is given. */
    boolean hasConstants() {
        return !constants.isEmpty() || storedIn != null;
    }

    /** Whether some object is given. */
    boolean hasObjects() {
        // those of parameters aren't there if none is known, see ofObjects
        return self != null || !objects.isEmpty();
    }

    /** What a method called with constants is given: these, and the same for fields. */
    MethodInput forCallee(List<Object> constants) {
        return new MethodInput(null, List.of(), constants, storedIn, stored);
    }

    /** A parameter's constant, or {@code null}. */
    Object constant(int index) {
        return index < constants.size() ? constants.get(index) : null;
    }

    /** The objects a parameter is, or {@code null} if not known. */
    Map<String, Set<AVal.Alloc>> objects(int index) {
        return index < objects.size() ? objects.get(index) : null;
    }

    /** Any objects of the classes some are of. */
    static Map<String, Set<AVal.Alloc>> ofAny(Map<String, Set<AVal.Alloc>> objects) {
        if (objects == null) {
            return null;
        }
        final Map<String, Set<AVal.Alloc>> result = new TreeMap<>();
        objects.keySet().forEach(type -> result.put(type, ANY));
        return result;
    }

    /** What may be either of two: {@code null} if either isn't known. */
    static Map<String, Set<AVal.Alloc>> either(Map<String, Set<AVal.Alloc>> a, Map<String, Set<AVal.Alloc>> b) {
        if (a == null || b == null) {
            return null;
        }
        if (a.equals(b)) {
            return a;
        }
        final Map<String, Set<AVal.Alloc>> result = new TreeMap<>(a);
        b.forEach((type, sites) -> result.merge(type, sites, MethodInput::eitherSites));
        return result;
    }

    static Set<AVal.Alloc> eitherSites(Set<AVal.Alloc> a, Set<AVal.Alloc> b) {
        if (a.isEmpty() || b.isEmpty()) {
            return ANY;
        }
        final Set<AVal.Alloc> result = new HashSet<>(a);
        result.addAll(b);
        return result;
    }

    /** The objects that may be given by either of two calls to the same method. */
    MethodInput or(MethodInput other) {
        final int n = Math.min(objects.size(), other.objects.size());
        final List<Map<String, Set<AVal.Alloc>>> either = new ArrayList<>(n);
        for (int p = 0; p < n; p++) {
            either.add(either(objects.get(p), other.objects.get(p)));
        }
        return ofObjects(either(self, other.self), either);
    }

    /**
     * The classes of the objects, {@code null} where not known: the same for what differs only in which objects of them are
     * given.
     */
    List<Set<String>> classes() {
        final List<Set<String>> result = new ArrayList<>(objects.size() + 1);
        result.add(self == null ? null : self.keySet());
        for (Map<String, Set<AVal.Alloc>> p : objects) {
            result.add(p == null ? null : p.keySet());
        }
        return result;
    }

    /**
     * Whether the classes of objects given may tell more of a value: something of it isn't known
     * because of a call into analyzed code, or it's one of several constants, e.g. those of a getter's
     * overrides.
     */
    static boolean objectsMayTellMore(AVal value, Predicate<String> analyzed) {
        if (value.consts().size() > 1) {
            return true;
        }
        if (value.completeness() == AVal.Completeness.EXACT) {
            return false;
        }
        for (AVal.Unknown u : value.causes()) {
            if (u.detail() != null && (u.kind() == AVal.Cause.CALL || u.kind() == AVal.Cause.OVERRIDES
                    || u.kind() == AVal.Cause.UNFOLLOWED)) {
                // a call's is owner.name, the others' may say of what, then have owner.name+descriptor
                final int from = u.detail().lastIndexOf(' ') + 1;
                final int to = u.detail().indexOf('.', from);
                if (to > 0 && analyzed.test(u.detail().substring(from, to))) {
                    return true;
                }
            }
        }
        return false;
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
