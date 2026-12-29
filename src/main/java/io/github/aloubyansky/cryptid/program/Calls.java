package io.github.aloubyansky.cryptid.program;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Predicate;

/**
 * Which method a call runs, and which calls may run a method: the rules of the JVM over the class
 * table, in one place for all who follow calls, i.e. values, objects and reachability.
 *
 * <p>
 * Methods are {@code owner.name+descriptor}, members {@code name+descriptor}. Thread-safe once the
 * class table is complete.
 */
public final class Calls {

    private final Hierarchy classes;

    /**
     * Creates the rules over a class table.
     *
     * @param classes the class table, complete before the first question
     */
    public Calls(Hierarchy classes) {
        this.classes = classes;
    }

    /**
     * The class table the rules are over.
     *
     * @return the classes
     */
    public Hierarchy classes() {
        return classes;
    }

    /**
     * The method a call names, as the class declaring it has it: along the superclass chain, then
     * the interfaces.
     *
     * @param named the method as a call names it
     * @return the method declared, or {@code named} itself if no analyzed class declares it
     */
    public String declared(String named) {
        return classes.declaring(named);
    }

    /**
     * Whether a call naming a method runs that one and no other: it's static, private or final, or
     * of a final class, and declared by the class named. Never a constructor.
     *
     * @param view the classes as the caller sees them
     * @param named the method as the call names it
     * @return {@code true} if it does; {@code false} also for one the class named only inherits:
     *         ask for the one {@link #runOn} gives for that class
     */
    public static boolean runsNamed(Hierarchy.View view, String named) {
        final int dot = named.indexOf('.');
        final ClassInfo info = view.get(named.substring(0, dot));
        return info != null && info.exact().contains(named.substring(dot + 1));
    }

    /**
     * The method a virtual call runs on an object of a class: the one the class or its nearest
     * superclass declares. Default methods of interfaces aren't looked for.
     *
     * @param view the classes as the caller sees them
     * @param type the object's class, internal name
     * @param member the member called
     * @return the method, or {@code null} if no analyzed class of the chain declares it
     */
    public static String runOn(Hierarchy.View view, String type, String member) {
        final Set<String> seen = new HashSet<>();
        for (String t = type; t != null && seen.add(t);) {
            final ClassInfo info = view.get(t);
            if (info == null) {
                return null;
            }
            if (info.methods().contains(member)) {
                return t + "." + member;
            }
            t = info.superclass();
        }
        return null;
    }

    /**
     * The methods whose calls may run a method: itself, and the same method declared in any of its
     * class's supertypes. A call that names one of them may run another of its overrides instead.
     *
     * @param method the method
     * @return the methods, itself first, then its class's supertypes', nearest first
     */
    public List<String> named(String method) {
        final int dot = method.indexOf('.');
        final String member = method.substring(dot + 1);
        final List<String> result = new ArrayList<>(List.of(method));
        if (member.startsWith("<init>") || member.startsWith("<clinit>")) {
            return result;
        }
        for (String t : classes.supertypes(method.substring(0, dot))) {
            final ClassInfo ci = classes.get(t);
            if (ci != null && ci.methods().contains(member)) {
                result.add(t + "." + member);
            }
        }
        return result;
    }

    /**
     * Whether the JDK may call a method on an object of its class, as it overrides one of the
     * JDK's, e.g. an SPI's {@code engineGenerateKey}.
     *
     * @param method the method
     * @return {@code true} if a JDK supertype of its class declares or inherits it
     */
    public boolean jdkMayCall(String method) {
        final int dot = method.indexOf('.');
        final String member = method.substring(dot + 1);
        return anyJdkSupertype(classes::get, method.substring(0, dot), t -> Types.jdkMembers(t).contains(member));
    }

    /**
     * The members the JDK may call on an object of a class: those its JDK supertypes declare or
     * inherit.
     *
     * @param view the classes as the class's artifact sees them
     * @param type the class, internal name
     * @return the members
     */
    public static Set<String> jdkMembers(Hierarchy.View view, String type) {
        final Set<String> result = new HashSet<>();
        anyJdkSupertype(view::get, type, t -> {
            result.addAll(Types.jdkMembers(t));
            return false;
        });
        return result;
    }

    /** Whether a test accepts any of the nearest supertypes of a class that aren't analyzed, i.e. the JDK's. */
    private static boolean anyJdkSupertype(Function<String, ClassInfo> classes, String type, Predicate<String> test) {
        final Deque<String> todo = new ArrayDeque<>(List.of(type));
        final Set<String> seen = new HashSet<>();
        while (!todo.isEmpty()) {
            final String name = todo.pop();
            if (!seen.add(name)) {
                continue;
            }
            final ClassInfo info = classes.apply(name);
            if (info == null) {
                if (test.test(name)) {
                    return true;
                }
                continue;
            }
            todo.add(info.superclass() == null ? "java/lang/Object" : info.superclass());
            todo.addAll(info.interfaces());
        }
        return false;
    }
}
