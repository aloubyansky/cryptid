package io.github.aloubyansky.cryptid.bytecode;

import java.util.List;
import java.util.Set;

import io.github.aloubyansky.cryptid.Limit;

/**
 * Where constants selected by parameters of a method are chosen: up its callers as far as the
 * arguments passed for those parameters depend on the callers' own parameters.
 *
 * @param atCallers the constants, each at a caller's site choosing it: one passing a constant,
 *        or a value computed at runtime, for the parameters; the constants are the same at each
 * @param atCall whether they're also chosen outside the analyzed code, reported at the call
 *        itself: the parameters come into a method nothing analyzed calls
 * @param gaps where the choice is made by something nothing is known about, with why: a
 *        caller passing such a value, a method nothing analyzed calls
 * @param all whether every caller choosing gives constants, and nothing else: for a value of which
 *        none are known in its method, whether those found are all
 * @param limits the limits that made it less precise
 */
public record Selected(List<Hit> atCallers, boolean atCall, List<Gap> gaps, boolean all, Set<Limit> limits) {

    /**
     * Chosen at the call only, with no gaps.
     *
     * @return the answer
     */
    static Selected atCallOnly() {
        return new Selected(List.of(), true, List.of(), false, Set.of());
    }
}
