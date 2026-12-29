package io.github.aloubyansky.cryptid.program;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Predicate;

import io.smallrye.classfile.ClassModel;
import io.smallrye.classfile.constantpool.ClassEntry;
import io.smallrye.classfile.constantpool.PoolEntry;

/**
 * Collects the classes a JAR's classes reference, in their constant pools, that are neither among
 * them nor known, e.g. in no analyzed artifact and not the JDK's: where finding what can't run
 * starts.
 */
final class MissingReferences {

    private final Predicate<String> known;
    private final Map<String, Boolean> answers = new HashMap<>();
    private final Map<String, Set<String>> found = new TreeMap<>();

    /**
     * @param known whether a class is known to exist, by internal name; asked once per name
     */
    MissingReferences(Predicate<String> known) {
        this.known = known;
    }

    /** Takes a class. */
    void add(ClassModel cm) {
        Set<String> missing = null;
        for (PoolEntry e : cm.constantPool()) {
            if (!(e instanceof ClassEntry ce)) {
                continue;
            }
            String name = ce.asInternalName();
            if (name.startsWith("[")) {
                final int l = name.indexOf('L');
                if (l < 0) {
                    continue;
                }
                name = name.substring(l + 1, name.length() - 1);
            }
            Boolean k = answers.get(name);
            if (k == null) {
                k = known.test(name);
                answers.put(name, k);
            }
            if (!k) {
                if (missing == null) {
                    missing = found.computeIfAbsent(cm.thisClass().asInternalName(), c -> new TreeSet<>());
                }
                missing.add(name);
            }
        }
    }

    /**
     * The references of the classes taken.
     *
     * @param own whether a class is among them, known once all are
     * @return internal name of a class -> the unknown classes it references, sorted; empty if none
     */
    Map<String, Set<String>> found(Predicate<String> own) {
        found.values().removeIf(missing -> {
            missing.removeIf(own);
            return missing.isEmpty();
        });
        return found;
    }
}
