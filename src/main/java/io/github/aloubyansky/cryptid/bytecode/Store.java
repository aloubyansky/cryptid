package io.github.aloubyansky.cryptid.bytecode;

/**
 * What an instruction of a method stores where other code may read it. The values are in the
 * method's own terms: its parameters, and {@code this} as its receiver.
 */
sealed interface Store {

    /**
     * Into a field of an object. A field has one value over all objects, in which only parameters
     * are told apart by object; {@link ObjectFields} keeps the fields of each, which isn't read yet.
     *
     * @param object what the object may be
     * @param field the field, {@code owner.name}
     * @param value the value
     * @param at the site id of the storing instruction
     */
    record ToField(AVal object, String field, AVal value, int at) implements Store {
    }

    /**
     * Into a static field.
     *
     * @param field the field, {@code owner.name}
     * @param value the value
     */
    record ToStatic(String field, AVal value) implements Store {
    }

    /**
     * Into an array, at any index.
     *
     * @param array what the array may be
     * @param value the element's value
     */
    record ToArray(AVal array, AVal value) implements Store {
    }

    /**
     * Into a map, by a call its contract says puts.
     *
     * @param map what the map may be
     * @param key the key
     * @param value the value
     */
    record ToMap(AVal map, AVal key, AVal value) implements Store {
    }
}
