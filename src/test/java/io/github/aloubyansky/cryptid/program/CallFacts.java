package io.github.aloubyansky.cryptid.program;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/** Reads what methods call and instantiate for tests, as reading a program does. */
public final class CallFacts {

    private CallFacts() {
    }

    /**
     * Reads the facts of all methods of some classes.
     *
     * @param models the classes
     * @return the facts, in class then method order
     */
    public static List<MethodFacts> of(JarModels models) {
        final Set<String> classes = new LinkedHashSet<>();
        models.methods(null, m -> classes.add(m.substring(0, m.indexOf('.'))));
        final JarIndex.Builder builder = new JarIndex.Builder(new Names());
        final List<MethodFacts> facts = new ArrayList<>();
        for (String c : classes) {
            builder.add(models.classModel(c), null, facts);
        }
        return facts;
    }
}
