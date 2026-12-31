package io.github.aloubyansky.cryptid.bytecode;

import java.util.Map;

/**
 * What an object is given for a field, by a constructor, a setter or a store.
 *
 * @param values the values, by who gives them, in a stable order
 * @param more whether it may be given others, by code that isn't known to be on it
 */
public record ObjectSetup(Map<ProgramHeap.Giver, AVal> values, boolean more) {
}
