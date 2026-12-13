package io.github.aloubyansky.cryptid.detection;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.CodeLocation;
import io.github.aloubyansky.cryptid.OccurrenceMarks;
import io.github.aloubyansky.cryptid.bytecode.CallSite;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * Location of a detection: the call site's source file, line and method signature. Used as the
 * tree type {@code T} of sonar-cryptography's generic rule and value model.
 *
 * <p>It implements the {@code Tree} marker only for the tests that still run sonar-cryptography's
 * rules as a reference: two of them are lambdas typed on sonar-java's {@code Tree}.
 *
 * @param file the source file path
 * @param line the line number, from the {@code LineNumberTable}
 * @param signature the called method in sonar-java's format
 * @param methodName the called method's name
 * @param code the call in the result model, or {@code null} where there is none, e.g. in tests
 * @param marks what the value at it says beyond its constants, for the occurrences of the assets
 *     the value gives
 */
public record Loc(String file, int line, String signature, String methodName, CodeLocation code, OccurrenceMarks marks)
        implements Tree {

    /** No marks for none. */
    public Loc {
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
    public Loc(String file, int line, String signature, String methodName, CodeLocation code) {
        this(file, line, signature, methodName, code, OccurrenceMarks.NONE);
    }

    /**
     * This location for a value with marks.
     *
     * @param m the marks, or {@code null} for none
     * @return the location with them
     */
    public Loc withMarks(OccurrenceMarks m) {
        return m == null || m.equals(marks) ? this : new Loc(file, line, signature, methodName, code, m);
    }

    /**
     * A location without a code location, e.g. for probing factories.
     *
     * @param file the source file path
     * @param line the line number
     * @param signature the called method in sonar-java's format
     * @param methodName the called method's name
     */
    public Loc(String file, int line, String signature, String methodName) {
        this(file, line, signature, methodName, null, OccurrenceMarks.NONE);
    }

    /**
     * The location of a call site, without a code location.
     *
     * @param cs the call site
     * @return its source file, line and called method
     */
    public static Loc of(CallSite cs) {
        return of(cs, null);
    }

    /**
     * The location of a call site in an artifact.
     *
     * @param cs the call site
     * @param artifact the artifact containing it, or {@code null} for no code location
     * @return its source file, line and called method, with its code location
     */
    public static Loc of(CallSite cs, ArtifactCoordinates artifact) {
        return new Loc(cs.sourceFile(), cs.line(), cs.signature(), cs.name(),
                artifact == null ? null : CodeLocations.of(artifact, cs));
    }
}
