package io.github.aloubyansky.cryptid.bytecode;

import java.util.Comparator;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;

/**
 * A call, with its method's interpretation and artifact.
 *
 * @param caller the calling method
 * @param call the call
 * @param artifact the caller's artifact, or {@code null}
 * @param prefix the caller's artifact path followed by {@code /}, or empty
 */
public record Call(MethodResult caller, CallSite call, ArtifactCoordinates artifact, String prefix) {

    /** The order calls are resolved in, as for sites. */
    static final Comparator<Call> ORDER = Comparator.comparing((Call c) -> c.prefix() + c.caller().sourceFile())
            .thenComparingInt(c -> c.call().line())
            .thenComparing(c -> c.caller().method())
            .thenComparing(c -> c.call().signature());

    /**
     * The path of the caller's artifact.
     *
     * @return the path, or empty
     */
    String path() {
        return prefix.isEmpty() ? "" : prefix.substring(0, prefix.length() - 1);
    }
}
