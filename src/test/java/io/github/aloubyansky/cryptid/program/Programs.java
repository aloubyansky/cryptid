package io.github.aloubyansky.cryptid.program;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.List;
import java.util.Set;

import io.github.aloubyansky.cryptid.InputArtifact;
import io.github.aloubyansky.cryptid.util.Parallel;

/** Reads programs for tests as an analysis does, without entry points. */
public final class Programs {

    private Programs() {
    }

    /**
     * Reads a program.
     *
     * @param jars the JAR cache to read with, which the caller closes
     * @param inputs the artifacts
     * @return the program
     */
    public static Program read(JarCache jars, List<InputArtifact> inputs) {
        try {
            return Program.read(inputs, Set.of(), new Parallel(1), jars);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
