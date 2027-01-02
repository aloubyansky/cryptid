package io.github.aloubyansky.cryptid;

import java.util.Arrays;
import java.util.Locale;
import java.util.Optional;
import java.util.stream.Collectors;

/**
 * A limit of the analysis: it trades precision for time or size. Which value is right depends on the
 * program, so each can be set for it ({@link Limits}). The defaults are to do for ordinary code. Where
 * one matters, the occurrence says so ({@link AssetOccurrence#limits()}).
 */
public enum Limit {
    /** The constants a value may be; with more, none of them is kept, and the value is unknown. */
    CONSTANTS_PER_VALUE(32, true, "constants one value may be; with more, it's unknown"),
    /** The parameters, e.g. constructors', a value read from a field may come from; more are left out. */
    SOURCES_PER_VALUE(16, true, "parameters, e.g. of constructors, one field's value may come from; more are left out"),
    /** The different objects callers give a method that are told apart; with more, they're taken together. */
    INPUTS_PER_METHOD(16, false, "different objects callers give a method that are told apart"),
    /** The calls followed down from a method for the objects it's given. */
    CALLS_DOWN(8, true, "calls followed down from a method for the objects it's given"),
    /** The combinations of constants a call passes that its method is evaluated for. */
    COMBINATIONS_PER_CALL(16, true, "combinations of constants passed by one call a method is evaluated for"),
    /** The different constants one caller's choice gives a method on the way to a crypto call; of more, nothing is known. */
    INPUTS_PER_CALLER(256, true, "different constants one caller's choice gives a method on the way to a crypto call"),
    /**
     * The places, objects and parameters of methods, one crypto object is followed through, nearest first. One that gets into
     * code handling any object, e.g. as a bean, would be followed through much of the program.
     */
    PLACES_PER_OBJECT(500, true, "places one crypto object is followed through for the calls made on it"),
    /** The algorithms one object states over its names, sizes, parameters and parts, unless it has more names. */
    ALTERNATIVES_PER_OBJECT(16, true, "algorithms stated for one object, over its names, sizes and parameters"),
    /** The times a method is interpreted again as what it reads changes. */
    INTERPRETATIONS_PER_METHOD(20, true, "times a method is interpreted as what it reads changes");

    private final int defaultValue;
    private final boolean stopsEarly;
    private final String description;

    Limit(int defaultValue, boolean stopsEarly, String description) {
        this.defaultValue = defaultValue;
        this.stopsEarly = stopsEarly;
        this.description = description;
    }

    /**
     * The name it's set and reported by.
     *
     * @return e.g. {@code constants-per-value}
     */
    public String label() {
        return name().toLowerCase(Locale.ROOT).replace('_', '-');
    }

    /**
     * The value if none is set.
     *
     * @return the default
     */
    public int defaultValue() {
        return defaultValue;
    }

    /**
     * Whether the analysis stops where the limit is reached, so that how much would be needed isn't known.
     *
     * @return {@code false} if the most seen is all there is
     */
    public boolean stopsEarly() {
        return stopsEarly;
    }

    /**
     * What's limited.
     *
     * @return the description, for a user choosing a value
     */
    public String description() {
        return description;
    }

    /**
     * The limit of a name.
     *
     * @param label the name, as {@link #label} gives it
     * @return the limit, or empty if there's none
     */
    public static Optional<Limit> of(String label) {
        return Arrays.stream(values()).filter(l -> l.label().equals(label)).findFirst();
    }

    /** All names, for messages. */
    static String labels() {
        return Arrays.stream(values()).map(Limit::label).collect(Collectors.joining(", "));
    }
}
