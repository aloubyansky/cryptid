package io.github.aloubyansky.cryptid.bytecode;

import java.lang.constant.ClassDesc;
import java.lang.constant.MethodTypeDesc;
import java.util.Comparator;
import java.util.List;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;

/**
 * A call into an analyzed class. A site is equal to itself only.
 *
 * @param from the call, with its method
 * @param file the caller's source file, prefixed with its artifact path
 * @param args per parameter position: the argument, or {@code null} if not tracked
 */
public record Site(Call from, String file, Arg[] args) {

    /** The order call sites are resolved in, independent of the order they were found in. */
    static final Comparator<Site> ORDER = Comparator.comparing(Site::file)
            .thenComparingInt(Site::line)
            .thenComparing(Site::callerMethod)
            .thenComparing(Site::signature);

    /**
     * The site of a call, with its arguments of types values are resolved for that carry constants
     * or parameter provenance.
     *
     * @param c the call
     * @return the site, or {@code null} if no argument is of a type values are resolved for
     */
    static Site of(Call c) {
        final CallSite cs = c.call();
        final List<ClassDesc> types = MethodTypeDesc.ofDescriptor(cs.descriptor).parameterList();
        Arg[] args = null;
        for (int p = 0; p < cs.args.length && p < types.size(); p++) {
            if (isResolvableType(types.get(p))) {
                if (args == null) {
                    args = new Arg[cs.args.length];
                }
                // also an argument nothing is known about: the caller exists, passing a runtime value
                args[p] = new Arg(cs.args[p].passed());
            }
        }
        return args == null ? null : new Site(c, c.prefix() + c.caller().sourceFile(), args);
    }

    /**
     * Whether arguments of a type are indexed: {@code int}, and objects, e.g. a {@code String} or
     * a library's static field, the values specs turn into names and sizes, and {@code boolean}, which chooses one.
     *
     * @param type the parameter type
     * @return {@code true} for {@code int}, {@code boolean} and class types
     */
    static boolean isResolvableType(ClassDesc type) {
        final String d = type.descriptorString();
        return d.charAt(0) == 'L' || d.equals("I") || d.equals("Z");
    }

    /**
     * The call.
     *
     * @return one of its method's
     */
    public CallSite call() {
        return from.call();
    }

    /**
     * The calling method's interpretation.
     *
     * @return the method
     */
    public MethodResult caller() {
        return from.caller();
    }

    /**
     * The caller's artifact.
     *
     * @return the artifact, or {@code null} if not known
     */
    public ArtifactCoordinates artifact() {
        return from.artifact();
    }

    /**
     * The calling method.
     *
     * @return {@code owner.name+descriptor}
     */
    public String callerMethod() {
        return from.caller().method();
    }

    /**
     * The caller's source file.
     *
     * @return the file, without the artifact path
     */
    public String sourceFile() {
        return from.caller().sourceFile();
    }

    /**
     * The call's line.
     *
     * @return the line
     */
    public int line() {
        return from.call().line();
    }

    /**
     * The invoked method.
     *
     * @return its signature in sonar-java's format
     */
    public String signature() {
        return from.call().signature();
    }

    /**
     * The invoked method's name.
     *
     * @return the name
     */
    public String name() {
        return from.call().name();
    }

    /**
     * The call's element index in the caller's code.
     *
     * @return the index, or -1 if not known
     */
    public int index() {
        return from.call().index();
    }

    @Override
    public boolean equals(Object o) {
        return this == o;
    }

    @Override
    public int hashCode() {
        return System.identityHashCode(this);
    }
}
