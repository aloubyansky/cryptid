package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.aloubyansky.cryptid.Limit;

/** Collects the gaps of an answer, each once, with the causes found for it. */
public final class Gaps {
    private record Key(Gap.Kind kind, String method, Site at, String servedClass) {
    }

    private final Map<Key, Gap> found = new LinkedHashMap<>();
    private final Set<Limit> limits = EnumSet.noneOf(Limit.class);

    /**
     * Adds a gap.
     *
     * @param kind why
     * @param method the method where it is
     * @param at the site the value is reported at there, {@code null} for the call itself
     * @param chain the calls from there down to the call itself, or {@code null}; the first
     *        known is kept
     * @param causes why the value there may be something nothing is known about
     */
    void add(Gap.Kind kind, String method, Site at, CallChain chain, Set<AVal.Unknown> causes) {
        add(new Gap(kind, method, at, chain, causes, null));
    }

    void add(Gap gap) {
        found.merge(new Key(gap.kind(), gap.method(), gap.at(), gap.servedClass()), gap, (a, b) -> new Gap(a.kind(),
                a.method(), a.at(), a.chain() == null ? b.chain() : a.chain(), AVal.causes(a.causes(), b.causes()),
                a.servedClass()));
    }

    /** Adds limits that made the answer less precise: it may have more than is right, or more may be missing. */
    void limited(Set<Limit> reached) {
        limits.addAll(reached);
    }

    /** The limits that made the answer less precise. */
    Set<Limit> limits() {
        return limits;
    }

    List<Gap> list() {
        final List<Gap> gaps = new ArrayList<>(found.values());
        gaps.sort(Gap.ORDER);
        return List.copyOf(gaps);
    }
}
