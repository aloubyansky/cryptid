package io.github.aloubyansky.cryptid;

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
 */
public record OccurrenceMarks(boolean open, List<String> causes) {

    /** No marks. */
    public static final OccurrenceMarks NONE = new OccurrenceMarks(false, List.of());

    /** Copies the causes. */
    public OccurrenceMarks {
        causes = List.copyOf(causes);
    }

    /**
     * Whether there are none.
     *
     * @return {@code true} if not open and without causes
     */
    public boolean isEmpty() {
        return !open && causes.isEmpty();
    }

    /**
     * These and others, e.g. of two arguments giving the same asset at a location.
     *
     * @param other the others, or {@code null}
     * @return both: open if either is, the causes of both, sorted
     */
    public OccurrenceMarks merge(OccurrenceMarks other) {
        if (other == null || other.isEmpty() || other.equals(this)) {
            return this;
        }
        if (isEmpty()) {
            return other;
        }
        final TreeSet<String> all = new TreeSet<>(causes);
        all.addAll(other.causes);
        return new OccurrenceMarks(open || other.open, List.copyOf(all));
    }
}
