package io.github.aloubyansky.cryptid.program;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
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
    /** Found on the first question, once the class table is complete. */
    private volatile SubclassInterfaces subclassInterfaces;
    /** The classes extending each class directly; found on the first question, too. */
    private volatile Map<String, List<String>> subclasses;
    /** The classes and lambdas extending or implementing each type directly; found on the first question, too. */
    private volatile Map<String, List<String>> subtypes;
    /** A method as a call names it -> the only one it may run, or empty. */
    private final Map<String, Optional<String>> only = new ConcurrentHashMap<>();
    /** A method as a call names it -> all it may run. */
    private final Map<String, Collection<String>> runBy = new ConcurrentHashMap<>();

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
     * superclass declares, or else the default method of an interface.
     *
     * @param view the classes as the caller sees them
     * @param type the object's class, internal name
     * @param member the member called
     * @return the method, or {@code null} if no analyzed class declares it, or a class that isn't
     *         analyzed may
     */
    public static String runOn(Hierarchy.View view, String type, String member) {
        final Set<String> seen = new HashSet<>();
        for (String t = type; t != null && seen.add(t);) {
            final ClassInfo info = view.get(t);
            if (info == null) {
                final LambdaClass lambda = t.equals(type) ? LambdaClass.named(t) : null;
                if (lambda != null) {
                    return lambda.member().equals(member) ? lambda.runs()
                            : defaultMethodOf(view, lambda.type(), member);
                }
                return t.equals(type) || !leavesToInterfaces(t, member) ? null
                        : defaultMethod(type, member, n -> {
                            final ClassInfo i = view.get(n);
                            return i == null ? List.of() : supers(i.superclass(), i.interfaces());
                        }, n -> {
                            final ClassInfo i = view.get(n);
                            return i != null && i.methods().contains(member);
                        });
            }
            if (info.methods().contains(member)) {
                return t + "." + member;
            }
            t = info.superclass();
        }
        return null;
    }

    /** The default method a lambda has for a member it doesn't implement. */
    private static String defaultMethodOf(Hierarchy.View view, String type, String member) {
        final String method = runOn(view, type, member);
        return method == null || view.get(method.substring(0, method.indexOf('.'))) == null ? null : method;
    }

    /**
     * Whether every object of the program a virtual call may be on runs one of some methods: of each
     * class that is, extends or implements the type named, and of each lambda, in any JAR. Objects
     * the JDK makes at run time, i.e. proxies, aren't known of.
     *
     * @param named the method as the call names it
     * @param methods the methods
     * @return {@code false} if one runs another, or one that isn't known
     */
    boolean runOnly(String named, Collection<String> methods) {
        return ofEach(named, method -> method != null && methods.contains(method));
    }

    /**
     * The methods a virtual call may run, whatever object it's on: of each class of the program that is, extends or implements
     * the type named, and of each lambda, in any JAR.
     *
     * @param named the method as the call names it
     * @return the methods known, sorted; none for an object of a class running one that isn't analyzed
     */
    public Collection<String> runBy(String named) {
        return runBy.computeIfAbsent(named, n -> {
            final Set<String> result = new TreeSet<>();
            ofEach(n, method -> {
                if (method != null) {
                    result.add(method);
                }
                return true;
            });
            return List.copyOf(result);
        });
    }

    /**
     * Gives the method run on objects of each class of the program, and by each lambda, that is of the type a call names,
     * {@code
     * null} where it isn't known, until one isn't accepted.
     *
     * @return whether all were accepted
     */
    private boolean ofEach(String named, Predicate<String> accept) {
        final int dot = named.indexOf('.');
        final String member = named.substring(dot + 1);
        final Hierarchy.View view = classes.view(List.of());
        final Set<String> seen = new HashSet<>();
        final Deque<String> todo = new ArrayDeque<>(List.of(named.substring(0, dot)));
        while (!todo.isEmpty()) {
            final String type = todo.poll();
            if (!seen.add(type)) {
                continue;
            }
            todo.addAll(subtypes().getOrDefault(type, List.of()));
            final ClassInfo info = classes.get(type);
            // a lambda's has none
            if ((info == null ? LambdaClass.named(type) != null : info.instantiable())
                    && !accept.test(runOn(view, type, member))) {
                return false;
            }
        }
        return true;
    }

    /** The classes and lambdas extending or implementing each type directly. */
    private Map<String, List<String>> subtypes() {
        Map<String, List<String>> result = subtypes;
        if (result == null) {
            synchronized (this) {
                result = subtypes;
                if (result == null) {
                    result = new HashMap<>();
                    for (String type : classes.names()) {
                        final ClassInfo info = classes.get(type);
                        for (String s : supers(info.superclass(), info.interfaces())) {
                            if (!Types.isJdkClass(s)) {
                                result.computeIfAbsent(s, k -> new ArrayList<>()).add(type);
                            }
                        }
                    }
                    for (LambdaClass l : classes.lambdas()) {
                        result.computeIfAbsent(l.type(), k -> new ArrayList<>()).add(l.name());
                    }
                    subtypes = result;
                }
            }
        }
        return result;
    }

    /**
     * The only method a virtual call may run, whatever object it's on: the one each class of the
     * program that is or extends the class named, and that objects can be of, runs.
     *
     * @param named the method as the call names it
     * @return the method, or {@code null} if there are several, none, or a class may run one that
     *         isn't analyzed; also if an interface is named, as a lambda or a proxy may implement it
     *         without being a class of the program
     */
    public String only(String named) {
        return only.computeIfAbsent(named, this::findOnly).orElse(null);
    }

    private Optional<String> findOnly(String named) {
        final int dot = named.indexOf('.');
        final String owner = named.substring(0, dot);
        final String member = named.substring(dot + 1);
        if (!isClass(owner)) {
            return Optional.empty();
        }
        final Hierarchy.View view = classes.view(List.of());
        final Map<String, List<String>> below = subclasses();
        final Deque<String> todo = new ArrayDeque<>(List.of(owner));
        String result = null;
        while (!todo.isEmpty()) {
            final String type = todo.poll();
            todo.addAll(below.getOrDefault(type, List.of()));
            if (!classes.get(type).instantiable()) {
                continue;
            }
            final String method = runOn(view, type, member);
            if (method == null || result != null && !result.equals(method)) {
                return Optional.empty();
            }
            result = method;
        }
        return Optional.ofNullable(result);
    }

    private Map<String, List<String>> subclasses() {
        Map<String, List<String>> result = subclasses;
        if (result == null) {
            synchronized (this) {
                result = subclasses;
                if (result == null) {
                    result = new HashMap<>();
                    for (String type : classes.names()) {
                        final String superclass = classes.get(type).superclass();
                        if (superclass != null && classes.get(superclass) != null) {
                            result.computeIfAbsent(superclass, k -> new ArrayList<>()).add(type);
                        }
                    }
                    subclasses = result;
                }
            }
        }
        return result;
    }

    /**
     * Whether a class that isn't analyzed, where the superclasses of an analyzed one end, leaves a
     * member to the interfaces: a class of the JDK that doesn't have it. Of any other nothing is known.
     */
    static boolean leavesToInterfaces(String type, String member) {
        return Types.isJdkClass(type) && !Types.jdkMembers(type).contains(member);
    }

    /** The direct supertypes of a class. */
    static List<String> supers(String superclass, List<String> interfaces) {
        if (superclass == null) {
            return interfaces;
        }
        final List<String> result = new ArrayList<>(interfaces.size() + 1);
        result.add(superclass);
        result.addAll(interfaces);
        return result;
    }

    /**
     * The default method a class gets whose superclasses don't have a member: the one of the
     * interface no other interface of the class having the member extends.
     *
     * @param type the class
     * @param member the member
     * @param supertypes the direct supertypes of a class or interface
     * @param declares whether an interface declares the member
     * @return the method, or {@code null} if no interface known declares it
     */
    static String defaultMethod(String type, String member, Function<String, List<String>> supertypes,
            Predicate<String> declares) {
        final Set<String> declaring = new LinkedHashSet<>();
        for (String t : above(type, supertypes)) {
            if (declares.test(t)) {
                declaring.add(t);
            }
        }
        for (String t : declaring) {
            boolean overridden = false;
            for (String o : declaring) {
                overridden |= !o.equals(t) && above(o, supertypes).contains(t);
            }
            if (!overridden) {
                return t + "." + member;
            }
        }
        return null;
    }

    private static Set<String> above(String type, Function<String, List<String>> supertypes) {
        final Set<String> result = new LinkedHashSet<>();
        final Deque<String> todo = new ArrayDeque<>(supertypes.apply(type));
        while (!todo.isEmpty()) {
            final String t = todo.poll();
            if (result.add(t)) {
                todo.addAll(supertypes.apply(t));
            }
        }
        return result;
    }

    /**
     * Whether a call on objects of some classes may run a method.
     *
     * @param types the objects' classes, or {@code null} if not known
     * @param method the method
     * @return {@code false} if none of the classes runs it
     */
    public boolean mayRun(Set<String> types, String method) {
        if (types == null) {
            return true;
        }
        final String member = method.substring(method.indexOf('.') + 1);
        for (String t : types) {
            final LambdaClass lambda = LambdaClass.named(t);
            if (lambda != null) {
                // of its interface's methods, all but the one it implements
                if (method.equals(lambda.runs()) || !lambda.member().equals(member)
                        && method.equals(classes.declaring(lambda.type() + "." + member))) {
                    return true;
                }
                continue;
            }
            if (method.equals(classes.declaring(t + "." + member))) {
                return true;
            }
        }
        return false;
    }

    /**
     * Whether one object may be of two types: unless both are classes neither of which extends the
     * other.
     *
     * @param a a type, internal name
     * @param b another
     * @return {@code true} also if one is an interface or isn't analyzed
     */
    public boolean mayBeBoth(String a, String b) {
        return extendsOrIs(a, b) || extendsOrIs(b, a) || !isClass(a) || !isClass(b);
    }

    private boolean extendsOrIs(String type, String superclass) {
        for (String t = type; t != null;) {
            if (t.equals(superclass)) {
                return true;
            }
            final ClassInfo info = classes.get(t);
            t = info == null ? null : info.superclass();
        }
        return false;
    }

    /** Whether a type is analyzed and a class, which has a constructor, as no interface does. */
    private boolean isClass(String type) {
        final ClassInfo info = classes.get(type);
        if (info == null) {
            return false;
        }
        for (String m : info.methods()) {
            if (m.startsWith("<init>")) {
                return true;
            }
        }
        return false;
    }

    /**
     * The methods whose calls may run a method: itself, and the same method declared in any
     * supertype of its class, or of a subclass inheriting it, see {@link SubclassInterfaces}. A call that names one of them may
     * run another of its overrides instead.
     *
     * @param method the method
     * @return the methods, itself first, then its class's supertypes', nearest first, then those of
     *         its subclasses' interfaces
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
        result.addAll(subclassInterfaces().methods().getOrDefault(method, Set.of()));
        return result;
    }

    private SubclassInterfaces subclassInterfaces() {
        SubclassInterfaces result = subclassInterfaces;
        if (result == null) {
            synchronized (this) {
                result = subclassInterfaces;
                if (result == null) {
                    result = SubclassInterfaces.of(classes);
                    subclassInterfaces = result;
                }
            }
        }
        return result;
    }

    /**
     * Whether the JDK may call a method on an object of its class, as it overrides one of the
     * JDK's, e.g. an SPI's {@code engineGenerateKey}.
     *
     * @param method the method
     * @return {@code true} if a JDK supertype of its class, or of a subclass inheriting it, declares
     *         or inherits it
     */
    public boolean jdkMayCall(String method) {
        final int dot = method.indexOf('.');
        final String member = method.substring(dot + 1);
        return anyJdkSupertype(classes::get, method.substring(0, dot), t -> Types.jdkMembers(t).contains(member))
                || subclassInterfaces().calledByJdk().contains(method);
    }

    /**
     * Whether the JCA may create the objects of a method's class, which then has to be registered by a
     * provider: one extending a JDK's engine class, whose methods providers implement as {@code engine*},
     * unlike e.g. a {@code Runnable}, which the program creates.
     *
     * @param method the method
     * @return {@code true} if a JDK supertype of its class has such a method
     */
    public boolean jcaMayCreate(String method) {
        return anyJdkSupertype(classes::get, method.substring(0, method.indexOf('.')), t -> {
            for (String member : Types.jdkMembers(t)) {
                if (member.startsWith("engine")) {
                    return true;
                }
            }
            return false;
        });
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
