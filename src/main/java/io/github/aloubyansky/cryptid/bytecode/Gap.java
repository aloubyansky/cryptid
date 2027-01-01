package io.github.aloubyansky.cryptid.bytecode;

import java.util.Comparator;
import java.util.Set;

/**
 * Where an answer may be incomplete.
 *
 * @param kind why
 * @param method the method where it is: the call's method, a caller passing an open or unknown
 *        value, a method without callers
 * @param at the site the value is reported at there: {@code null} for the call itself, the
 *        caller's site passing the value, or, for a method without callers, the site in it passing
 *        the value on, {@code null} if it's the call's method
 * @param chain the calls from {@code at} down to the call itself, see {@link Hit#chain}
 * @param causes why the value there may be something nothing is known about, see {@link
 *        AVal#causes()}: a method without callers is one, {@link AVal.Cause#NO_CALLERS}
 * @param servedClass as {@link Hit#servedClass}
 */
public record Gap(Kind kind, String method, Site at, CallChain chain, Set<AVal.Unknown> causes, String servedClass) {

    /**
     * What is known where an answer may be incomplete: at the call, or at a caller's site passing
     * the value ({@link Gap#at()}); why is the gap's causes.
     */
    public enum Kind {
        /** More constants than are tracked. */
        TOO_MANY,
        /** Constants or sources, and something else besides: the causes say what. */
        OPEN,
        /**
         * Nothing: no constants there; e.g. a value computed at runtime, also where callers may pass
         * another, or a method nothing analyzed calls, {@link AVal.Cause#NO_CALLERS}.
         */
        UNKNOWN
    }

    /** The order gaps are listed in, independent of the order they were found in. */
    static final Comparator<Gap> ORDER = Comparator.comparing(Gap::kind)
            .thenComparing(Gap::method)
            .thenComparing(Gap::at, Comparator.nullsFirst(Site.ORDER))
            .thenComparing(Gap::servedClass, Comparator.nullsFirst(Comparator.naturalOrder()));

    /**
     * Whether no constant is known there: what the value may be is chosen at runtime as far as the
     * analyzed code shows, by code outside it, or is one of more constants than are kept.
     *
     * @return {@code true} for {@link Kind#UNKNOWN} and {@link Kind#TOO_MANY}
     */
    public boolean unresolved() {
        return kind != Kind.OPEN;
    }
}
