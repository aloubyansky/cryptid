package io.github.aloubyansky.cryptid.bytecode;

import java.util.Collection;
import java.util.Comparator;
import java.util.List;
import java.util.Set;

/**
 * What methods and static fields of other analyzed artifacts produce, for an {@link Analyzer}
 * interpreting one artifact: the summary of a method a call runs (exact or dispatched by receiver
 * class), and the value of a static field, as interpreting them in their own artifact gives. A
 * summary or field not made yet is {@link #PENDING_SUMMARY} / {@link #PENDING}, and values only
 * grow: a reader is interpreted again when they do, so that what it gives doesn't depend on the
 * order questions are asked in.
 */
public interface ExternalReturns {

    /**
     * What a method of another analyzed artifact returns: its value without local objects, whether
     * it may return its receiver ({@code this}), and the known allocated classes of its returned
     * objects.
     *
     * @param value the returned value
     * @param returnsReceiver whether the method may return its receiver ({@code this})
     * @param returnedTypes internal class names of allocated objects returned when all have known
     *        allocated classes; empty otherwise
     */
    record Summary(AVal.Passed value, boolean returnsReceiver, Set<String> returnedTypes) {

        /** Canonicalizes {@code returnedTypes} in natural order. */
        public Summary {
            returnedTypes = OrderedSet.copyOf(returnedTypes, Comparator.naturalOrder());
        }

        /**
         * Creates a summary carrying only a value, without receiver-return or returned-type facts.
         *
         * @param value the returned value
         */
        public Summary(AVal.Passed value) {
            this(value, false, Set.of());
        }
    }

    /** A field value not made yet, told apart by identity: its read gives no value yet. */
    AVal.Passed PENDING = AVal.PENDING.passed();

    /** A method summary not made yet, told apart by identity: its call gives no value yet. */
    Summary PENDING_SUMMARY = new Summary(PENDING);

    /** No other artifacts: calls into them return what nothing is known about. */
    ExternalReturns NONE = (call, questions) -> null;

    /**
     * What a call returns, as summarized so far, asking for its summary for the questions the
     * reading method is interpreted for.
     *
     * @param call the called method, {@code owner.name+descriptor} as referenced
     * @param questions the bits of the questions depending on the reader, or {@code null}
     * @return the summary, {@link #PENDING_SUMMARY} if it isn't made yet, or {@code null} if the
     *         call doesn't run exactly one method of another analyzed artifact, or what it returns
     *         isn't known
     */
    Summary returned(String call, long[] questions);

    /**
     * Asks for a summary read before for more questions, those now depending on its reader.
     *
     * @param call the called method, {@code owner.name+descriptor} as referenced
     * @param questions question bits
     */
    default void request(String call, long[] questions) {
    }

    /**
     * Resolves a virtual or interface call on a known concrete receiver class to the implementing
     * method in another analyzed artifact, or {@code null} if not in another analyzed artifact.
     *
     * @param receiverType internal name of the receiver's concrete class
     * @param member {@code name+descriptor}
     * @return the implementing method {@code owner.name+descriptor} in another artifact, or {@code null}
     */
    default String dispatchTarget(String receiverType, String member) {
        return null;
    }

    /**
     * What a resolved method of another analyzed artifact returns (from {@link #dispatchTarget}),
     * as summarized so far, asking for its summary for the questions the reading method is
     * interpreted for.
     *
     * @param target the resolved method, {@code owner.name+descriptor}
     * @param questions the bits of the questions depending on the reader, or {@code null}
     * @return the summary, {@link #PENDING_SUMMARY} if it isn't made yet, or {@code null}
     */
    default Summary dispatched(String target, long[] questions) {
        return null;
    }

    /**
     * What a static field of another analyzed artifact holds, as summarized so far, asking for
     * its writers to be interpreted for the questions the reading method is interpreted for.
     *
     * @param field the field, {@code owner.name}
     * @param questions the bits of the questions depending on the reader, or {@code null}
     * @return the field's value, {@link #PENDING} if its writers aren't settled yet, or
     *         {@code null} if the field isn't in another analyzed artifact or nothing was stored
     */
    default AVal.Passed field(String field, long[] questions) {
        return null;
    }

    /**
     * Asks for a static field read before for more questions, those now depending on its reader.
     *
     * @param field the field, {@code owner.name}
     * @param questions question bits
     */
    default void requestField(String field, long[] questions) {
    }

    /**
     * Waits until the summaries {@link #returned} and {@link #field} gave are final, for an
     * analysis outside the artifacts' own: the calls whose summaries changed since are returned,
     * and the fields whose values changed since are available from {@link #changedFields}.
     *
     * @return the calls, {@code owner.name+descriptor} as referenced; empty if none changed
     */
    default Collection<String> settle() {
        return List.of();
    }

    /**
     * The static fields whose values changed in the latest {@link #settle}.
     *
     * @return the fields, {@code owner.name}; empty if none changed
     */
    default Collection<String> changedFields() {
        return List.of();
    }

    /**
     * What a call returns for constants passed for some of its parameters, the called method
     * interpreted with them in its artifact ({@link Analyzer#specializedReturn}).
     *
     * @param call the called method, {@code owner.name+descriptor} as referenced
     * @param bound per parameter index, the constant passed, or {@code null}
     * @return what it returns, or {@code null} if it isn't evaluated
     */
    default AVal.Passed evaluated(String call, Object[] bound) {
        return null;
    }

    /**
     * Whether a class is in another analyzed artifact, as the interpreted artifact sees the
     * classes: its static fields are the analysis's, not a library's whose names say what they are.
     *
     * @param internalName the class
     * @return {@code true} if another analyzed artifact has it
     */
    default boolean inOtherArtifact(String internalName) {
        return false;
    }
}
