package io.github.aloubyansky.cryptid.program;

import java.util.function.Function;
import java.util.function.Predicate;

/**
 * Which class declares a field. Code names the class it accesses a field through, which may only
 * inherit it: {@code D.alg} where {@code D}'s constructor stores it, {@code C.alg} where the getter
 * of its superclass {@code C} reads it. They're one field, named here as the class declaring it has
 * it.
 */
final class Fields {

    private final Function<String, ClassInfo> classes;
    private final Predicate<String> declared;

    /**
     * @param classes gives a class by its internal name, or {@code null} if it isn't known
     * @param declared whether a field, {@code owner.name}, is declared by the class it names
     */
    Fields(Function<String, ClassInfo> classes, Predicate<String> declared) {
        this.classes = classes;
        this.declared = declared;
    }

    /**
     * Names a field by the class declaring it, found as the JVM does: in the class named, its
     * interfaces, then its superclass, each with its own supertypes.
     *
     * @param named the field as code names it, {@code owner.name}
     * @return the field declared, or {@code named} itself if no known class declares it, e.g. one
     *         inherited from a class of the JDK
     */
    String declaring(String named) {
        final int dot = named.indexOf('.');
        final String found = find(named.substring(0, dot), named.substring(dot));
        return found == null ? named : found;
    }

    private String find(String owner, String dotName) {
        final String field = owner + dotName;
        if (declared.test(field)) {
            return field;
        }
        final ClassInfo info = classes.apply(owner);
        if (info == null) {
            return null;
        }
        for (String i : info.interfaces()) {
            final String found = find(i, dotName);
            if (found != null) {
                return found;
            }
        }
        return info.superclass() == null ? null : find(info.superclass(), dotName);
    }
}
