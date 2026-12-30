package io.github.aloubyansky.cryptid.bytecode;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

/**
 * What the objects of the program hold, whatever artifact creates them or stores into them: their
 * fields, kept with the object, as at run time. What arrays and maps hold is in each artifact's
 * {@link Heap} still; those are to become part of this one (step 5 of the value analysis in
 * {@code docs/design-modelling.md}).
 *
 * <p>
 * Objects are known by the sites creating them. What's stored into one that isn't known is kept as
 * {@link #ANY_OBJECT}'s: it may be in the field of each. {@link StoresAtCalls} fills it between rounds,
 * by one thread; any may read it while questions are asked. Nothing does yet (D26).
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

    /** Object, or {@link #ANY_OBJECT} -> what its fields hold. */
    private final Map<Integer, Map<Stored, AVal>> fields = new HashMap<>();

    /**
     * What the fields of an object hold.
     *
     * @param object the site creating it, or {@link #ANY_OBJECT}
     * @return the values, each with where it was chosen
     */
    Map<Stored, AVal> fields(int object) {
        return Collections.unmodifiableMap(fields.getOrDefault(object, Map.of()));
    }

    /** Adds a value to those a field holds. */
    void store(Stored field, AVal value) {
        fields.computeIfAbsent(field.object(), k -> new HashMap<>()).merge(field, value, AVal::merge);
    }
}
