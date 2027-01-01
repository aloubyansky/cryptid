package io.github.aloubyansky.cryptid;

import java.util.Collection;
import java.util.List;
import java.util.TreeSet;

/**
 * What an occurrence's values say beyond their constants: whether a value chosen there may be
 * something else, and why values chosen there are unknown, see {@link AssetOccurrence#openValues()}
 * and {@link AssetOccurrence#unresolved()}. Carried from the argument giving an asset to its
 * occurrence, so that an argument's marks don't go to assets another argument gives.
 *
 * @param open whether a value chosen there may be other than its constants
 * @param causes why values chosen there are unknown, sorted, each once
 * @param limits the limits of the analysis that made what's known there less precise, by their {@link
 *        Limit#label names}, sorted, each once
 */
public record OccurrenceMarks(boolean open, List<String> causes, List<String> limits) {

    /** No marks. */
    public static final OccurrenceMarks NONE = new OccurrenceMarks(false, List.of(), List.of());

    /** Copies the lists. */
    public OccurrenceMarks {
        causes = List.copyOf(causes);
        limits = List.copyOf(limits);
    }

    /**
     * Marks without limits.
     *
     * @param open whether a value chosen there may be other than its constants
     * @param causes why values chosen there are unknown, sorted, each once
     */
    public OccurrenceMarks(boolean open, List<String> causes) {
        this(open, causes, List.of());
    }

    /**
     * Marks of limits only.
     *
     * @param limits the limits that made what's known less precise
     * @return the marks, {@link #NONE} without limits
     */
    public static OccurrenceMarks limited(Collection<Limit> limits) {
        return limits.isEmpty() ? NONE
                : new OccurrenceMarks(false, List.of(), limits.stream().map(Limit::label).distinct().sorted().toList());
    }

    /**
     * Whether there are none.
     *
     * @return {@code true} if not open, without causes and limits
     */
    public boolean isEmpty() {
        return !open && causes.isEmpty() && limits.isEmpty();
    }

    /**
     * These and others, e.g. of two arguments giving the same asset at a location.
     *
     * @param other the others, or {@code null}
     * @return both: open if either is, the causes and limits of both, sorted
     */
    public OccurrenceMarks merge(OccurrenceMarks other) {
        if (other == null || other.isEmpty() || other.equals(this)) {
            return this;
        }
        if (isEmpty()) {
            return other;
        }
        return new OccurrenceMarks(open || other.open, union(causes, other.causes), union(limits, other.limits));
    }

    private static List<String> union(List<String> a, List<String> b) {
        if (b.isEmpty() || a.equals(b)) {
            return a;
        }
        final TreeSet<String> all = new TreeSet<>(a);
        all.addAll(b);
        return List.copyOf(all);
    }
}
