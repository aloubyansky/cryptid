package io.github.aloubyansky.cryptid.program;

import java.util.ArrayDeque;
import java.util.Collection;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * The methods called through an interface their own class doesn't implement: {@code class HashSink
 * extends Hash implements Sink {}}, where {@code Hash} has the method of {@code Sink}. Nothing in
 * {@code Hash} says so, only its subclasses do, so all classes are gone through once.
 *
 * @param methods a method -> the interfaces' methods whose calls may run it that way
 * @param calledByJdk the methods the JDK may call that way, as the interface is one of its own
 */
record SubclassInterfaces(Map<String, Set<String>> methods, Set<String> calledByJdk) {

    /**
     * Finds the methods.
     *
     * @param classes the class table, complete
     * @return the methods
     */
    static SubclassInterfaces of(Hierarchy classes) {
        final SubclassInterfaces result = new SubclassInterfaces(new HashMap<>(), new HashSet<>());
        for (String type : classes.names()) {
            final ClassInfo info = classes.get(type);
            // a class without interfaces of its own gets no method called that its superclass doesn't
            if (!info.interfaces().isEmpty() && info.superclass() != null && classes.get(info.superclass()) != null) {
                for (String i : withSuperinterfaces(classes, info.interfaces())) {
                    result.add(classes, info, i);
                }
            }
        }
        return result;
    }

    /** Adds the methods of an interface of a class that the class inherits from a superclass not implementing it. */
    private void add(Hierarchy classes, ClassInfo type, String implemented) {
        final ClassInfo info = classes.get(implemented);
        final Collection<String> members = info == null ? Types.jdkMembers(implemented) : info.methods();
        for (String member : members) {
            if (member.startsWith("<") || type.methods().contains(member)) {
                continue;
            }
            final String declaring = declaring(classes, type.superclass(), member);
            if (declaring == null || classes.supertypes(declaring).contains(implemented)) {
                continue;
            }
            final String method = declaring + "." + member;
            if (info == null) {
                calledByJdk.add(method);
            } else {
                methods.computeIfAbsent(method, k -> new TreeSet<>()).add(implemented + "." + member);
            }
        }
    }

    private static String declaring(Hierarchy classes, String type, String member) {
        for (String t = type; t != null;) {
            final ClassInfo info = classes.get(t);
            if (info == null) {
                return null;
            }
            if (info.methods().contains(member)) {
                return t;
            }
            t = info.superclass();
        }
        return null;
    }

    private static Set<String> withSuperinterfaces(Hierarchy classes, List<String> interfaces) {
        final Set<String> result = new HashSet<>();
        final Deque<String> todo = new ArrayDeque<>(interfaces);
        while (!todo.isEmpty()) {
            final String i = todo.poll();
            final ClassInfo info = result.add(i) ? classes.get(i) : null;
            if (info != null) {
                todo.addAll(info.interfaces());
            }
        }
        return result;
    }
}
