package io.github.aloubyansky.cryptid.bytecode;

/**
 * A lookup in a map by a key that isn't known, whose value a call passes on.
 *
 * @param by the call passing it, {@code null} for the call asked about itself
 */
public record Lookup(Site by) {

    /** A lookup in the method of the call asked about. */
    static final Lookup HERE = new Lookup(null);
}
