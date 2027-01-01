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
import java.util.TreeSet;
import java.util.function.Predicate;

/**
 * The objects a call gives a method, for interpreting it with them: their classes decide which
 * methods its calls on those objects run, and the objects what their fields hold, as at run time.
 * Such an interpretation is for that call only, so what it stores isn't applied and what its calls
 * give isn't published.
 *
 * <p>
 * Objects are given as the classes they are of, internal names, each with the sites creating those of
 * the class, or {@link #ANY} if not all of these are known; {@code null} if not all classes are known.
 *
 * @param self what {@code this} is
 * @param params per parameter, what's passed
 */
record GivenObjects(Map<String, Set<AVal.Alloc>> self, List<Map<String, Set<AVal.Alloc>>> params) {

    /** In place of the sites creating the objects of a class: they may be any. */
    static final Set<AVal.Alloc> ANY = Set.of();

    /** Of a call nothing is known about. */
    static final GivenObjects NONE = new GivenObjects(null, List.of());

    /** What a method nothing calls is given: no object at all, for {@code this} and each parameter. */
    static GivenObjects nobody(String method) {
        final int params = MethodTypeDesc.ofDescriptor(method.substring(method.indexOf('('))).parameterCount();
        return new GivenObjects(Map.of(), Collections.nCopies(params, Map.of()));
    }

    /** Whether it's {@link #nobody}'s. */
    boolean none() {
        return self != null && self.isEmpty();
    }

    /** Objects given, {@link #NONE} if none are known. */
    static GivenObjects of(Map<String, Set<AVal.Alloc>> self, Map<String, Set<AVal.Alloc>>[] params) {
        boolean any = self != null;
        for (Map<String, Set<AVal.Alloc>> p : params) {
            any |= p != null;
        }
        return any ? new GivenObjects(self, Arrays.asList(params)) : NONE;
    }

    /** What a parameter's object is, or {@code null} if not known. */
    Map<String, Set<AVal.Alloc>> param(int index) {
        return index < params.size() ? params.get(index) : null;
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
        b.forEach((type, sites) -> result.merge(type, sites, GivenObjects::eitherSites));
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

    /** What may be given by either of two calls to the same method. */
    GivenObjects or(GivenObjects other) {
        final int n = Math.min(params.size(), other.params.size());
        final List<Map<String, Set<AVal.Alloc>>> either = new ArrayList<>(n);
        for (int p = 0; p < n; p++) {
            either.add(either(params.get(p), other.params.get(p)));
        }
        return new GivenObjects(either(self, other.self), either);
    }

    /** The classes alone, {@code null} where not known: the same for what differs only in which objects of them are given. */
    List<Set<String>> classes() {
        final List<Set<String>> result = new ArrayList<>(params.size() + 1);
        result.add(self == null ? null : self.keySet());
        for (Map<String, Set<AVal.Alloc>> p : params) {
            result.add(p == null ? null : p.keySet());
        }
        return result;
    }

    /** Tells interpretations of a method with different objects apart. */
    String key() {
        final StringBuilder sb = new StringBuilder("@");
        append(sb, self);
        for (Map<String, Set<AVal.Alloc>> p : params) {
            append(sb.append(','), p);
        }
        return sb.toString();
    }

    private static void append(StringBuilder sb, Map<String, Set<AVal.Alloc>> objects) {
        if (objects != null) {
            for (String c : objects.size() == 1 ? objects.keySet() : new TreeSet<>(objects.keySet())) {
                sb.append(c);
                final Set<AVal.Alloc> of = objects.get(c);
                for (AVal.Alloc a : of.size() < 2 ? of : new TreeSet<>(of)) {
                    sb.append('#').append(a);
                }
                sb.append('|');
            }
        }
    }

    /**
     * Whether the classes of objects given may tell more of a value: something of it isn't known
     * because of a call into analyzed code, or it's one of several constants, e.g. those of a getter's
     * overrides.
     */
    static boolean mayTellMore(AVal value, Predicate<String> analyzed) {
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
}
