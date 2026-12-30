package io.github.aloubyansky.cryptid.program;

import java.util.List;
import java.util.Set;

/**
 * A class's supertypes and declared methods, as the class table holds it.
 *
 * @param superclass internal name of the superclass, {@code null} for {@code java.lang.Object}
 * @param interfaces internal names of the directly implemented interfaces
 * @param methods declared methods as {@code name + descriptor}
 * @param exact the declared methods a call naming them runs exactly, {@code name + descriptor}:
 *        static, private and final ones, and all of a final class, without constructors
 * @param instantiable whether objects can be of this class itself: it's neither abstract nor an interface
 */
public record ClassInfo(String superclass, List<String> interfaces, Set<String> methods, Set<String> exact,
        boolean instantiable) {

    /**
     * A class objects can be of.
     *
     * @param superclass internal name of the superclass, {@code null} for {@code java.lang.Object}
     * @param interfaces internal names of the directly implemented interfaces
     * @param methods declared methods as {@code name + descriptor}
     * @param exact the declared methods a call naming them runs exactly
     */
    public ClassInfo(String superclass, List<String> interfaces, Set<String> methods, Set<String> exact) {
        this(superclass, interfaces, methods, exact, true);
    }

    /**
     * A class objects can be of, without methods a call runs exactly.
     *
     * @param superclass internal name of the superclass, {@code null} for {@code java.lang.Object}
     * @param interfaces internal names of the directly implemented interfaces
     * @param methods declared methods as {@code name + descriptor}
     */
    public ClassInfo(String superclass, List<String> interfaces, Set<String> methods) {
        this(superclass, interfaces, methods, Set.of());
    }
}
