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
 */
public record Arg(AVal.Passed value, List<Hit> chosen) {

    /**
     * An argument without constants chosen elsewhere.
     *
     * @param value the argument
     */
    public Arg(AVal.Passed value) {
        this(value, List.of());
    }
}
