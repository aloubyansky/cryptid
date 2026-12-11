package io.github.aloubyansky.cryptid.bytecode;

import java.util.Collection;

/**
 * What methods of other analyzed artifacts return, for an {@link Analyzer} interpreting one
 * artifact: the summary of a method a call runs exactly (static, private, final, or of a final
 * class), as interpreting the method in its own artifact gives it. A summary is fixed once made, so
 * that an interpretation reading it doesn't depend on the order questions are asked in.
 */
public interface ExternalReturns {

    /** No other artifacts: calls into them return what nothing is known about. */
    ExternalReturns NONE = new ExternalReturns() {
        @Override
        public void prepare(Collection<String> calls) {}

        @Override
        public AVal.Passed returned(String call) {
            return null;
        }
    };

    /**
     * Makes the summaries of called methods, before an interpretation reads them. It may
     * interpret methods of other artifacts, so it's called without holding a lock an
     * interpretation takes.
     *
     * @param calls called methods, {@code owner.name+descriptor} as referenced
     */
    void prepare(Collection<String> calls);

    /**
     * What a call returns, from a summary {@link #prepare} made.
     *
     * @param call the called method, {@code owner.name+descriptor} as referenced
     * @return the summary, or {@code null} if the call doesn't run exactly one method of another
     *     analyzed artifact, or what it returns isn't known
     */
    AVal.Passed returned(String call);
}
