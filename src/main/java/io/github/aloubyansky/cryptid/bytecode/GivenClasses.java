package io.github.aloubyansky.cryptid.bytecode;

import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/**
 * The classes of the objects a call gives a method, for interpreting it with them: they decide which
 * methods its calls on those objects run, as they do at run time. Such an interpretation is for that
 * call only, so what it stores isn't applied and what its calls give isn't published.
 *
 * @param self the classes {@code this} is of, internal names, or {@code null} if not known
 * @param params per parameter, the classes of the object passed, or {@code null} if not known
 */
record GivenClasses(Set<String> self, List<Set<String>> params) {

    /** Of a call nothing is known about. */
    static final GivenClasses NONE = new GivenClasses(null, List.of());

    /** Classes given, {@link #NONE} if none are known. */
    static GivenClasses of(Set<String> self, Set<String>[] params) {
        boolean any = self != null;
        for (Set<String> p : params) {
            any |= p != null;
        }
        return any ? new GivenClasses(self, Arrays.asList(params)) : NONE;
    }

    /** The classes a parameter's object is of, or {@code null} if not known. */
    Set<String> param(int index) {
        return index < params.size() ? params.get(index) : null;
    }

    /** Tells interpretations of a method with different classes apart. */
    String key() {
        final StringBuilder sb = new StringBuilder("@");
        append(sb, self);
        for (Set<String> p : params) {
            append(sb.append(','), p);
        }
        return sb.toString();
    }

    private static void append(StringBuilder sb, Set<String> classes) {
        if (classes != null) {
            for (String c : classes.size() == 1 ? classes : new TreeSet<>(classes)) {
                sb.append(c).append('|');
            }
        }
    }
}
