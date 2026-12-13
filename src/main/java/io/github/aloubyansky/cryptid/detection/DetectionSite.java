package io.github.aloubyansky.cryptid.detection;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.CodeLocation;
import io.github.aloubyansky.cryptid.OccurrenceMarks;
import io.github.aloubyansky.cryptid.bytecode.CallSite;

/**
 * Location of a detection: the call site's source file, line and method signature. Used as the
 * tree type {@code T} of sonar-cryptography's generic value model.
 *
 * @param file the source file path
 * @param line the line number, from the {@code LineNumberTable}
 * @param signature the called method in sonar-java's format
 * @param methodName the called method's name
 * @param code the call in the result model, or {@code null} where there is none, e.g. in tests
 * @param marks what the value at it says beyond its constants, for the occurrences of the assets
 *        the value gives
 */
public record DetectionSite(String file, int line, String signature, String methodName, CodeLocation code,
        OccurrenceMarks marks) {

    /** No marks for none. */
    public DetectionSite {
        marks = marks == null ? OccurrenceMarks.NONE : marks;
    }

    /**
     * A location without marks.
     *
     * @param file the source file path
     * @param line the line number
     * @param signature the called method in sonar-java's format
     * @param methodName the called method's name
     * @param code the call in the result model, or {@code null}
     */
    public DetectionSite(String file, int line, String signature, String methodName, CodeLocation code) {
        this(file, line, signature, methodName, code, OccurrenceMarks.NONE);
    }

    /**
     * This location for a value with marks.
     *
     * @param m the marks, or {@code null} for none
     * @return the location with them
     */
    public DetectionSite withMarks(OccurrenceMarks m) {
        return m == null || m.equals(marks) ? this : new DetectionSite(file, line, signature, methodName, code, m);
    }

    /**
     * A location without a code location, e.g. for probing factories.
     *
     * @param file the source file path
     * @param line the line number
     * @param signature the called method in sonar-java's format
     * @param methodName the called method's name
     */
    public DetectionSite(String file, int line, String signature, String methodName) {
        this(file, line, signature, methodName, null, OccurrenceMarks.NONE);
    }

    /**
     * The location of a call site, without a code location.
     *
     * @param cs the call site
     * @return its source file, line and called method
     */
    public static DetectionSite of(CallSite cs) {
        return of(cs, null);
    }

    /**
     * The location of a call site in an artifact.
     *
     * @param cs the call site
     * @param artifact the artifact containing it, or {@code null} for no code location
     * @return its source file, line and called method, with its code location
     */
    public static DetectionSite of(CallSite cs, ArtifactCoordinates artifact) {
        return new DetectionSite(cs.sourceFile(), cs.line(), cs.signature(), cs.name(),
                artifact == null ? null : CodeLocations.of(artifact, cs));
    }
}
