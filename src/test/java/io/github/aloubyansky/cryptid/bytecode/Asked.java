package io.github.aloubyansky.cryptid.bytecode;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.Optional;
import java.util.function.Supplier;

import io.github.aloubyansky.cryptid.util.Parallel;

/** Asks an index one question at a time, interpreting what it needs in between, as an analysis does for many. */
public final class Asked {

    private Asked() {
    }

    /** The answer to a question, with as many rounds as it takes. */
    public static <T> T of(DemandCallIndex index, Supplier<T> question) {
        try {
            for (;;) {
                final Optional<T> answer = index.ask(question);
                if (answer.isPresent()) {
                    return answer.get();
                }
                if (!index.round(new Parallel(1))) {
                    throw new AssertionError("Open with nothing to interpret");
                }
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
