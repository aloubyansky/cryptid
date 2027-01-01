package io.github.aloubyansky.cryptid;

import java.util.Arrays;
import java.util.Map;

/** The values of the analysis's limits, for one program: the defaults, but for those set. */
public final class Limits {

    private static final Limits DEFAULTS = new Limits(Arrays.stream(Limit.values()).mapToInt(Limit::defaultValue).toArray());

    /** By the limits' ordinals. */
    private final int[] values;

    private Limits(int[] values) {
        this.values = values;
    }

    /**
     * The default limits.
     *
     * @return the limits
     */
    public static Limits defaults() {
        return DEFAULTS;
    }

    /**
     * The value of a limit.
     *
     * @param limit the limit
     * @return its value, at least 1
     */
    public int of(Limit limit) {
        return values[limit.ordinal()];
    }

    /**
     * These limits with one set.
     *
     * @param limit the limit
     * @param value its value
     * @return the limits
     * @throws IllegalArgumentException if the value is less than 1
     */
    public Limits with(Limit limit, int value) {
        if (value < 1) {
            throw new IllegalArgumentException("The limit " + limit.label() + " must be at least 1: " + value);
        }
        final int[] changed = values.clone();
        changed[limit.ordinal()] = value;
        return new Limits(changed);
    }

    /**
     * These limits with some set by their names.
     *
     * @param byLabel name, see {@link Limit#label}, -> value
     * @return the limits
     * @throws IllegalArgumentException if there's no limit of a name, or a value is less than 1
     */
    public Limits with(Map<String, Integer> byLabel) {
        Limits result = this;
        for (Map.Entry<String, Integer> e : byLabel.entrySet()) {
            final Limit limit = Limit.of(e.getKey()).orElseThrow(() -> new IllegalArgumentException(
                    "No limit is named " + e.getKey() + "; there are " + Limit.labels()));
            if (e.getValue() == null) {
                throw new IllegalArgumentException("The limit " + e.getKey() + " has no value");
            }
            result = result.with(limit, e.getValue());
        }
        return result;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof Limits other && Arrays.equals(values, other.values);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(values);
    }

    /** Each limit with its value, in a fixed order, e.g. to tell runs apart by. */
    @Override
    public String toString() {
        final StringBuilder sb = new StringBuilder();
        for (Limit l : Limit.values()) {
            sb.append(sb.isEmpty() ? "" : " ").append(l.label()).append('=').append(of(l));
        }
        return sb.toString();
    }
}
