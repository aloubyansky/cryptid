package io.github.aloubyansky.cryptid.bytecode;

import java.util.Collection;
import java.util.List;

/**
 * What methods of other analyzed artifacts return, for an {@link Analyzer} interpreting one
 * artifact: the summary of a method a call runs exactly (static, private, final, or of a final
 * class), as interpreting the method in its own artifact gives it. A summary not made yet is
 * {@link #PENDING}, and a summary only grows: a reader is interpreted again when it does, so
 * that what it gives doesn't depend on the order questions are asked in.
 */
public interface ExternalReturns {

    /** A summary not made yet, told apart by identity: its call gives no value yet. */
    AVal.Passed PENDING = AVal.PENDING.passed();

    /** No other artifacts: calls into them return what nothing is known about. */
    ExternalReturns NONE = (call, questions) -> null;

    /**
     * What a call returns, as summarized so far, asking for its summary for the questions the
     * reading method is interpreted for.
     *
     * @param call the called method, {@code owner.name+descriptor} as referenced
     * @param questions the bits of the questions depending on the reader, or {@code null}
     * @return the summary, {@link #PENDING} if it isn't made yet, or {@code null} if the call
     *         doesn't run exactly one method of another analyzed artifact, or what it returns
     *         isn't known
     */
    AVal.Passed returned(String call, long[] questions);

    /**
     * Asks for a summary read before for more questions, those now depending on its reader.
     *
     * @param call the called method, {@code owner.name+descriptor} as referenced
     * @param questions question bits
     */
    default void request(String call, long[] questions) {
    }

    /**
     * Waits until the summaries {@link #returned} gave are final, for an analysis outside the
     * artifacts' own: the calls whose summaries changed since are to be read again.
     *
     * @return the calls, {@code owner.name+descriptor} as referenced; empty if none changed
     */
    default Collection<String> settle() {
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
