package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * What the objects of the program hold, whatever artifact creates them or stores into them: their
 * fields, kept with the object, as at run time. What arrays and maps hold is in each artifact's
 * {@link Heap} still; those are to become part of this one (step 5 of the value analysis in
 * {@code docs/design-modelling.md}).
 *
 * <p>
 * Objects are known by the sites creating them. What's stored into one that isn't known is kept as
 * {@link #ANY_OBJECT}'s: it may be in the field of each. {@link StoresAtCalls} fills it between rounds,
 * by one thread; interpretations read it within one ({@link Reads#held}), and any thread while questions
 * are asked.
 *
 * <p>
 * What an object holds, {@link #held(int, String)}, is what code that may run stores (D27). What it's
 * {@link #given}, by whom, is of all code: a name chosen in code that never runs is reported there, as
 * not reached (D28).
 */
final class ProgramHeap {

    /** In place of the site creating an object: one that isn't known. */
    static final int ANY_OBJECT = Integer.MIN_VALUE;
    /** In place of a site: the value isn't chosen yet, the callers pass it. */
    static final int NOT_CHOSEN = -1;

    /**
     * A field of an object, and where what's stored into it was chosen.
     *
     * @param object the site creating it, or {@link #ANY_OBJECT}; in {@link StoresAtCalls} also what a
     *        method is given
     * @param field the field, {@code owner.name}
     * @param at the site id of the call passing the value, or of the instruction storing it if it's
     *        the method's own; {@link #NOT_CHOSEN} for what a method is given, and objects
     */
    record Stored(int object, String field, int at) {
    }

    /** Object, or {@link #ANY_OBJECT} -> field -> what it holds, by where it was chosen. */
    private final Map<Integer, Map<String, Map<Integer, AVal>>> fields = new HashMap<>();
    private final LimitMeter limits;
    /** Object, or {@link #ANY_OBJECT} -> field -> what's given to it, by who gives it. */
    private final Map<Integer, Map<String, Map<Giver, AVal>>> given = new HashMap<>();
    /** The fields that hold more since {@link #takeChanged}. */
    private Set<String> changed = new HashSet<>();

    /** Starts with nothing held, keeping to an analysis's limits. */
    ProgramHeap(LimitMeter limits) {
        this.limits = limits;
    }

    /** The analysis's limits. */
    LimitMeter limits() {
        return limits;
    }

    /**
     * What's stored into a field of an object.
     *
     * @param object the site creating it, or {@link #ANY_OBJECT}
     * @param field the field, {@code owner.name}
     * @return the values, by where each was chosen, see {@link Stored#at}
     */
    Map<Integer, AVal> held(int object, String field) {
        return Collections.unmodifiableMap(fields.getOrDefault(object, Map.of()).getOrDefault(field, Map.of()));
    }

    /**
     * What of a field's value, as stored into any object, some objects hold: the constants stored into
     * one of them or into an object that isn't known. What a caller passed stays, as it says itself
     * which objects it's for ({@link AVal.StoredParam}).
     *
     * @param objects the sites creating them
     * @param field the field, {@code owner.name}
     * @param value what's stored into it in any object
     * @return the value, the same one if nothing of it is known to be only others'; {@link AVal#NONE} if
     *         nothing is stored into theirs
     */
    AVal held(Collection<Integer> objects, String field, AVal value) {
        final Set<Object> consts = new HashSet<>();
        final List<Integer> all = new ArrayList<>(objects);
        all.add(ANY_OBJECT);
        boolean any = false;
        for (int object : all) {
            for (AVal v : fields.getOrDefault(object, Map.of()).getOrDefault(field, Map.of()).values()) {
                if (v.completeness() != AVal.Completeness.EXACT) {
                    // Must keep all: what isn't known may be what others hold, e.g. in a copy made
                    // through a getter that could be overridden
                    return value;
                }
                any = true;
                consts.addAll(v.consts());
            }
        }
        if (!any) {
            return AVal.NONE;
        }
        if (value.completeness() == AVal.Completeness.EXACT && consts.equals(value.consts())) {
            return value;
        }
        if (value.stored().isEmpty()) {
            return new AVal(consts, AVal.Completeness.EXACT, value.params(), value.stored(), value.objects(),
                    value.selectors(), Set.of());
        }
        // Constants the value doesn't have are what callers passed, found by following these: must not be taken for
        // all then
        final boolean complete = value.consts().containsAll(consts);
        final Set<Object> kept = new HashSet<>(value.consts());
        kept.retainAll(consts);
        return new AVal(kept, complete ? AVal.Completeness.EXACT : value.completeness(), value.params(), value.stored(),
                value.objects(), value.selectors(), complete ? Set.of() : value.causes());
    }

    /**
     * Who gives an object a field's value: the method that knows the object, where the value may still
     * depend on what that method is given itself.
     *
     * @param method the method, {@code owner.name+descriptor}, whose terms the value is in
     * @param at as {@link Stored#at}
     */
    record Giver(String method, int at) {
    }

    /** What's given to a field of an object, before the callers of the methods giving it fill it in. */
    Map<Giver, AVal> given(int object, String field) {
        return Collections.unmodifiableMap(given.getOrDefault(object, Map.of()).getOrDefault(field, Map.of()));
    }

    /** Adds a value to those given to a field of an object. */
    void give(int object, String field, Giver by, AVal value) {
        given.computeIfAbsent(object, k -> new HashMap<>()).computeIfAbsent(field, k -> new LinkedHashMap<>(2))
                .merge(by, value, (a, b) -> a.merge(b, limits));
    }

    /** Adds a value to those a field holds. */
    void store(Stored field, AVal value) {
        final Map<Integer, AVal> held = fields.computeIfAbsent(field.object(), k -> new HashMap<>())
                .computeIfAbsent(field.field(), k -> new HashMap<>(2));
        final AVal before = held.get(field.at());
        final AVal merged = before == null ? value : before.merge(value, limits);
        if (merged != before) {
            held.put(field.at(), merged);
            changed.add(field.field());
        }
    }

    /** The fields that hold more, in some object, since this was last called. */
    Set<String> takeChanged() {
        final Set<String> taken = changed;
        changed = new HashSet<>();
        return taken;
    }
}
