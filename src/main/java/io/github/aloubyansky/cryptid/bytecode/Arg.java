package io.github.aloubyansky.cryptid.bytecode;

import java.util.List;

/**
 * An argument as seen at a call site, in terms any analysis can use: without the caller's
 * objects.
 *
 * @param value its constants, the caller's parameters it may be passed through from, and the
 *        parameters of other methods kept in fields it may be, those of fields of objects of known
 *        sites left out when expanded into {@code chosen}
 * @param chosen constants of fields of objects of known sites, chosen at the calls on those
 *        objects in the caller's artifact, each with that call
 * @param gaps where those objects are given something that isn't known, or not all of it; without a
 *        site for what's looked up here
 */
public record Arg(AVal.Passed value, List<Hit> chosen, List<Gap> gaps) {

    /**
     * An argument without constants chosen elsewhere.
     *
     * @param value the argument
     */
    public Arg(AVal.Passed value) {
        this(value, List.of(), List.of());
    }
}
