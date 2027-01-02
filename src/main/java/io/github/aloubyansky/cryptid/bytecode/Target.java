package io.github.aloubyansky.cryptid.bytecode;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;

/**
 * A method a call may run.
 *
 * @param method the method, interpreted
 * @param artifact the artifact it's in, {@code null} if it has no coordinates
 * @param prefix the artifact's path followed by {@code /}, or empty, as a {@link Call}'s
 */
public record Target(MethodResult method, ArtifactCoordinates artifact, String prefix) {
}
