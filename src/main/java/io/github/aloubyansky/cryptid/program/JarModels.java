package io.github.aloubyansky.cryptid.program;

import java.io.IOException;
import java.lang.constant.DirectMethodHandleDesc;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.Collection;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Consumer;
import java.util.function.Predicate;
import java.util.stream.Stream;

import io.smallrye.classfile.Attributes;
import io.smallrye.classfile.ClassFile;
import io.smallrye.classfile.ClassModel;
import io.smallrye.classfile.CodeElement;
import io.smallrye.classfile.MethodModel;
import io.smallrye.classfile.instruction.InvokeDynamicInstruction;

/**
 * The classes of a JAR, or of all JARs of a program, for interpreting their methods: what decides which to interpret and what a
 * call may run, answered from what one walk over all code recorded ({@link JarIndex}), and the
 * classes themselves, each read when one of its methods is asked for and kept as long as this is.
 *
 * <p>
 * A {@link Program} records the index of each JAR as it reads it; whoever interprets has models of
 * their own over one ({@link Program#models(Path)}) or all ({@link Program#models()}). Models can also start empty and have
 * class
 * files added, whose bytes they keep. Not thread-safe.
 */
public final class JarModels {

    private static final ClassFile CLASS_FILE = ClassFile.of();
    /** The contracts of the JDK's maps. */
    public static final MapContracts MAPS = MapContracts.load();

    /**
     * The methods a virtual call may run among the parsed classes.
     *
     * @param methods the methods, each reading no field and calling nothing ({@link #isLeaf})
     * @param complete whether each class or lambda of the program the call may run on resolves to
     *        one of them, so that nothing else runs
     */
    public record Overrides(List<String> methods, boolean complete) {
    }

    /** Gives the class file of a class by its position in the index. */
    private interface ClassFiles {
        byte[] read(JarIndex index, int c);
    }

    private final Names names;
    private final ClassFiles classFiles;
    /** The class files added, by name, or {@code null} for a JAR of a program, whose index is complete. */
    private final Map<String, byte[]> added;
    private final JarIndex.Builder builder;
    /** The index of all classes added so far, or {@code null} if some were since it was built. */
    private JarIndex index;
    /** Which method a call runs, over the classes of the program, or of those added; {@code null} until asked. */
    private Calls program;

    /** The classes read so far, by internal name. */
    private final Map<String, ClassModel> read = new HashMap<>();
    /** Per class, the classes of the JAR extending or implementing it directly; built on first use. */
    private Map<String, IntList> subtypes;
    /** method as referenced, {@code owner.name+descriptor} -> what a virtual call to it may run. */
    private final Map<String, Overrides> overrides = new HashMap<>();

    /** Creates models of no classes, to add class files to. */
    public JarModels() {
        names = new Names();
        added = new HashMap<>();
        classFiles = (ix, c) -> added.get(ix.entry(c));
        builder = new JarIndex.Builder(names);
    }

    /**
     * Creates models of JARs already indexed.
     *
     * @param index the index, of one JAR or {@link JarIndex#of of several}
     * @param from the JARs, in the order of the indexes
     * @param jars the JAR cache, open for as long as the models are used
     * @param program which method a call runs, over the classes of all JARs
     */
    JarModels(JarIndex index, List<Path> from, JarCache jars, Calls program) {
        names = index.names();
        added = null;
        classFiles = (ix, c) -> jars.read(from.get(ix.part(c)), ix.entry(c));
        builder = null;
        this.index = index;
        this.program = program;
    }

    /**
     * Parses a class file.
     *
     * @param bytes the class file's bytes
     * @return the class, or {@code null} if the bytes can't be parsed as one
     */
    static ClassModel parse(byte[] bytes) {
        try {
            return CLASS_FILE.parse(bytes);
        } catch (RuntimeException e) {
            return null;
        }
    }

    /**
     * Reads all class files under a directory.
     *
     * @param dir the directory
     * @throws IOException if a file can't be read
     */
    public void addClasses(Path dir) throws IOException {
        try (Stream<Path> s = Files.walk(dir)) {
            for (Path p : s.filter(f -> f.toString().endsWith(".class")).sorted().toList()) {
                addClassFile(Files.readAllBytes(p));
            }
        }
    }

    /**
     * Reads one class file.
     *
     * @param bytes the class file's bytes; one that can't be parsed is skipped, while unreadable
     *        method code fails here
     */
    public void addClassFile(byte[] bytes) {
        if (added == null) {
            throw new IllegalStateException("The classes of a program's JAR are complete");
        }
        final ClassModel cm = parse(bytes);
        if (cm == null) {
            return;
        }
        builder.add(cm, null, null);
        added.putIfAbsent(cm.thisClass().asInternalName(), bytes);
        index = null;
        program = null;
        subtypes = null;
        overrides.clear();
    }

    /**
     * Reads the base-version classes of a JAR.
     *
     * @param jar the JAR
     * @param jars the JAR cache
     */
    public void addJar(Path jar, JarCache jars) {
        for (byte[] bytes : jars.readAll(jar)) {
            addClassFile(bytes);
        }
    }

    private JarIndex index() {
        if (index == null) {
            index = builder.build().withOwnFieldsDeclared();
        }
        return index;
    }

    /** Returns a class, read now if it wasn't yet, or {@code null} if it isn't one of the JAR's. */
    public ClassModel classModel(String internalName) {
        final ClassModel known = read.get(internalName);
        if (known != null) {
            return known;
        }
        final int c = index().classAt(internalName);
        if (c < 0) {
            return null;
        }
        final ClassModel cm = parse(classFiles.read(index(), c));
        read.put(internalName, cm);
        return cm;
    }

    /** Whether a class (by internal name) is one of the JAR's. */
    public boolean hasClass(String internalName) {
        return index().classAt(internalName) >= 0;
    }

    /**
     * Gives all methods, in class then method order.
     *
     * @param wanted the classes wanted, by internal name; {@code null} for all
     * @param to takes the methods, {@code owner.name+descriptor}
     */
    public void methods(Set<String> wanted, Consumer<String> to) {
        final JarIndex ix = index();
        for (int c = 0; c < ix.classCount(); c++) {
            if (wanted == null || wanted.contains(ix.className(c))) {
                for (int m = ix.methodsStart(c); m < ix.methodsEnd(c); m++) {
                    to.accept(ix.method(m));
                }
            }
        }
    }

    /**
     * Returns the superclass, interfaces and declared methods of every class, for resolving
     * called methods to their declaring class and calls through supertypes to their overrides.
     *
     * @return class infos by internal class name
     */
    public Map<String, ClassInfo> classInfos() {
        return index().classInfos();
    }

    /** Strips leading {@code L} and trailing {@code ;} from an object descriptor if present. */
    public static String stripDescriptor(String descriptor) {
        return descriptor.startsWith("L") && descriptor.endsWith(";")
                ? descriptor.substring(1, descriptor.length() - 1)
                : descriptor;
    }

    /**
     * Finds the methods with a call, or a method reference, that a test accepts, without
     * interpreting anything.
     *
     * @param test tests a call; asked once for each method called
     * @return the methods, {@code owner.name+descriptor}
     */
    public Set<String> methodsCalling(Predicate<CalledMethod> test) {
        return methodsCalling(Map.of(Boolean.TRUE, test)).getOrDefault(Boolean.TRUE, Set.of());
    }

    /**
     * Finds the methods with a call, or a method reference, that each of several tests accepts.
     *
     * @param <K> the tests' keys
     * @param tests tests of a call, by key; each asked once for each method called
     * @return the methods each test accepts a call of, {@code owner.name+descriptor}, by the
     *         test's key; a test accepting none has no entry
     */
    public <K> Map<K, Set<String>> methodsCalling(Map<K, Predicate<CalledMethod>> tests) {
        if (tests.size() > Long.SIZE) {
            throw new IllegalArgumentException(tests.size() + " tests, at most " + Long.SIZE + " can be told apart");
        }
        final JarIndex ix = index();
        final JarIndex.Rows referenced = ix.referenced();
        final List<Map.Entry<K, Predicate<CalledMethod>>> all = List.copyOf(tests.entrySet());
        // a method called from many places is tested once
        final Map<Integer, Long> accepted = new HashMap<>();
        final Map<K, Set<String>> result = new HashMap<>();
        for (int m = 0; m < ix.methodCount(); m++) {
            long by = 0;
            for (int i = referenced.start()[m]; i < referenced.start()[m + 1]; i++) {
                final int ref = referenced.values()[i];
                Long a = accepted.get(ref);
                if (a == null) {
                    a = accepting(all, called(names.name(ref >>> 1), (ref & 1) != 0));
                    accepted.put(ref, a);
                }
                by |= a;
            }
            for (int t = 0; by != 0; t++, by >>>= 1) {
                if ((by & 1) != 0) {
                    result.computeIfAbsent(all.get(t).getKey(), k -> new HashSet<>()).add(ix.method(m));
                }
            }
        }
        return result;
    }

    /** The tests accepting a call, one bit each. */
    private static <K> long accepting(List<Map.Entry<K, Predicate<CalledMethod>>> tests, CalledMethod call) {
        long result = 0;
        for (int t = 0; t < tests.size(); t++) {
            if (tests.get(t).getValue().test(call)) {
                result |= 1L << t;
            }
        }
        return result;
    }

    private static CalledMethod called(String method, boolean isStatic) {
        final int descriptor = method.indexOf('(');
        final int name = method.lastIndexOf('.', descriptor);
        return new CalledMethod.Named(method.substring(0, name), method.substring(name + 1, descriptor),
                method.substring(descriptor), isStatic);
    }

    /** Whether {@code method} can only be executed by a single implementation (static, private, final, or final class). */
    public boolean isExact(String method) {
        return index().is(index().methodAt(method), JarIndex.EXACT);
    }

    /** Whether {@code method} is a non-exact String/int/builder method dispatchable by receiver class. */
    public boolean isDispatchable(String method) {
        return index().is(index().methodAt(method), JarIndex.DISPATCHABLE);
    }

    /** Whether {@code method} reads no field and invokes nothing. */
    public boolean isLeaf(String method) {
        return index().is(index().methodAt(method), JarIndex.LEAF);
    }

    /** Whether {@code fieldKey} ({@code owner.name}) is an enum constant field. */
    public boolean isEnumConstantField(String fieldKey) {
        return index().isEnumConstantField(names.find(fieldKey));
    }

    /** Whether {@code fieldKey} ({@code owner.name}) is a private array field. */
    public boolean isPrivateArrayField(String fieldKey) {
        return index().isPrivateArrayField(names.find(fieldKey));
    }

    /** Methods reading {@code fieldKey} ({@code owner.name}) that put entries into maps. */
    public List<String> mapPutters(String fieldKey) {
        return names(index().mapPutters(names.find(fieldKey)));
    }

    /**
     * Names a field by the class declaring it, where the JAR's code names one that inherits it.
     *
     * @param named the field as code of the JAR names it, {@code owner.name}
     * @return the field, {@code owner.name}, with the class declaring it, if that's analyzed
     */
    public String declaredField(String named) {
        final int id = names.find(named);
        final int declared = index().declaredField(id);
        return declared == id ? named : names.name(declared);
    }

    /** Methods storing into {@code fieldKey} ({@code owner.name}). */
    public List<String> fieldWriters(String fieldKey) {
        return names(index().fieldWriters(names.find(fieldKey)));
    }

    private List<String> names(int[] ids) {
        if (ids.length == 0) {
            return List.of();
        }
        final String[] result = new String[ids.length];
        for (int i = 0; i < ids.length; i++) {
            result[i] = names.name(ids[i]);
        }
        return List.of(result);
    }

    /**
     * Returns the methods whose interpretation the values of some methods depend on: the methods
     * themselves, the methods storing into the fields they read, and the exact/dispatchable methods
     * and leaf overrides they call, transitively.
     *
     * @param roots methods, {@code owner.name+descriptor}
     * @return the closure, including the roots
     */
    public Set<String> closure(Collection<String> roots) {
        final Set<String> result = new HashSet<>(roots);
        final Deque<String> todo = new ArrayDeque<>(roots);
        final Consumer<String> add = m -> {
            if (result.add(m)) {
                todo.add(m);
            }
        };
        while (!todo.isEmpty()) {
            dependencies(todo.pop(), add);
        }
        return result;
    }

    /**
     * Gives the methods whose interpretation a method's values depend on directly, as {@link
     * #closure} follows them. One may be given more than once.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @param to takes the methods
     */
    public void dependencies(String method, Consumer<String> to) {
        final JarIndex ix = index();
        final int m = ix.methodAt(method);
        if (m < 0) {
            return;
        }
        final JarIndex.Rows reads = ix.fieldsRead();
        for (int i = reads.start()[m]; i < reads.start()[m + 1]; i++) {
            storing(reads.values()[i], to);
        }
        final JarIndex.Rows calls = ix.called();
        for (int i = calls.start()[m]; i < calls.start()[m + 1]; i++) {
            final int callee = calls.values()[i];
            final int target = ix.methodAt(callee);
            if (target < 0) {
                // called through a subclass, or super.m()
                final String inherited = inherited(names.name(callee));
                if (inherited != null && (isExact(inherited) || isDispatchable(inherited))) {
                    to.accept(inherited);
                }
            }
            final boolean exact = ix.is(target, JarIndex.EXACT);
            // exact methods, and those a virtual call may dispatch to by its receiver's class
            if (exact || ix.is(target, JarIndex.DISPATCHABLE)) {
                to.accept(names.name(callee));
            }
            // the only one a call on this may run
            final String only = exact ? null : onlyOnThis(method, names.name(callee));
            if (only != null && ix.methodAt(only) >= 0) {
                to.accept(only);
            }
            // and the overrides a virtual call may run, whose results it merges
            final Overrides o = exact ? null : overrides(names.name(callee));
            if (o != null) {
                o.methods().forEach(to);
            }
        }
    }

    /**
     * Gives the methods what a field holds depends on, as {@link #dependencies} does for each field a
     * method reads. One may be given more than once.
     *
     * @param field the field, {@code owner.name}, named by the class declaring it
     * @param to takes the methods
     */
    public void storing(String field, Consumer<String> to) {
        storing(names.find(field), to);
    }

    private void storing(int field, Consumer<String> to) {
        final JarIndex ix = index();
        final int[] writers = ix.fieldWriters(field);
        giveAll(writers, to);
        giveDelegating(writers, to);
        // an array in a private field is followed if none of its readers lets it leave
        if (ix.isPrivateArrayField(field)) {
            giveAll(ix.arrayFieldReaders(field), to);
        }
        // a map in the field gets its entries from the methods putting into it
        giveAll(ix.mapPutters(field), to);
    }

    /**
     * Gives the constructors calling one of some methods on the object being constructed, {@code
     * this(...)} or {@code super(...)}, transitively: an object made by one has its field stored
     * through it. Without them the call storing it isn't found, and the field is taken to be what any
     * call stores, e.g. all rows of xmlsec's {@code JCEMapper} for each lookup.
     */
    private void giveDelegating(int[] writers, Consumer<String> to) {
        // most writers aren't constructors others delegate to
        IntList found = null;
        for (int w : writers) {
            for (int c : index().delegating(w)) {
                if (found == null) {
                    found = new IntList();
                }
                found.addDistinct(c);
            }
        }
        for (int i = 0; found != null && i < found.size(); i++) {
            to.accept(names.name(found.get(i)));
            for (int c : index().delegating(found.get(i))) {
                found.addDistinct(c);
            }
        }
    }

    /**
     * The only method a call on {@code this} may run, whatever class the object is of: no class of
     * the program overrides it, or a single one implements it.
     *
     * @param method the calling method
     * @param named the method the call names, as its class has or inherits it
     * @return the method, of this JAR or another, or {@code null} if several may run, the call
     *         returns nothing, or it names another class, so that it's hardly on {@code this}
     */
    public String onlyOnThis(String method, String named) {
        final int dot = named.lastIndexOf('.', named.indexOf('('));
        if (named.endsWith(")V") || !method.startsWith(named.substring(0, dot + 1))) {
            return null;
        }
        return program().only(named);
    }

    private Calls program() {
        if (program == null) {
            final Hierarchy own = new Hierarchy();
            own.add(index().classInfos());
            own.addLambdas(index().lambdas());
            program = new Calls(own);
        }
        return program;
    }

    private void giveAll(int[] methods, Consumer<String> to) {
        for (int m : methods) {
            to.accept(names.name(m));
        }
    }

    /**
     * Returns methods with the methods calling them, transitively, without interpreting anything.
     *
     * @param methods methods, {@code owner.name+descriptor}
     * @return the methods and their callers
     */
    public Set<String> withCallers(Collection<String> methods) {
        final JarIndex ix = index();
        final JarIndex.Rows called = ix.called();
        // name+descriptor -> the methods calling it
        final Map<String, IntList> callers = new HashMap<>();
        for (int m = 0; m < ix.methodCount(); m++) {
            for (int i = called.start()[m]; i < called.start()[m + 1]; i++) {
                callers.computeIfAbsent(member(names.name(called.values()[i])), k -> new IntList()).add(m);
            }
        }
        final Set<String> result = new HashSet<>(methods);
        final Deque<String> todo = new ArrayDeque<>(methods);
        while (!todo.isEmpty()) {
            final IntList cs = callers.get(member(todo.pop()));
            for (int i = 0; cs != null && i < cs.size(); i++) {
                final String caller = ix.method(cs.get(i));
                if (result.add(caller)) {
                    todo.add(caller);
                }
            }
        }
        return result;
    }

    /**
     * The method of the JAR a call names, declared by the class it names or inherited by it from a
     * superclass.
     *
     * @param named the method as referenced, {@code owner.name+descriptor}
     * @return the method declared, or {@code null} if it's abstract, a constructor, or not declared
     *         by the JAR's classes up to the first of another
     */
    public String inherited(String named) {
        final int dot = named.lastIndexOf('.', named.indexOf('('));
        return named.charAt(dot + 1) == '<' ? null : implementation(named.substring(0, dot), named.substring(dot + 1));
    }

    /** The {@code name+descriptor} of a method. */
    private static String member(String method) {
        return method.substring(method.lastIndexOf('.', method.indexOf('(')) + 1);
    }

    /**
     * Resolves the concrete implementation of {@code member} ({@code name+descriptor}) on
     * {@code type}, its superclasses or, as a default method, its interfaces in the JAR, or
     * {@code null} if abstract or not found.
     */
    public String implementation(String type, String member) {
        final JarIndex ix = index();
        for (String t = type; t != null;) {
            final int c = ix.classAt(t);
            if (c < 0) {
                final LambdaClass lambda = t.equals(type) ? LambdaClass.named(t) : null;
                if (lambda != null) {
                    return !lambda.member().equals(member) ? implementation(lambda.type(), member)
                            : lambda.runs() != null && ix.methodAt(lambda.runs()) >= 0 ? lambda.runs() : null;
                }
                return t.equals(type) || !Calls.leavesToInterfaces(t, member) ? null : defaultMethod(type, member);
            }
            for (int m = ix.methodsStart(c); m < ix.methodsEnd(c); m++) {
                final String method = ix.method(m);
                if (method.length() == t.length() + 1 + member.length() && method.endsWith(member)) {
                    return ix.is(m, JarIndex.ABSTRACT) ? null : method;
                }
            }
            t = ix.superclass(c);
        }
        return null;
    }

    private String defaultMethod(String type, String member) {
        final JarIndex ix = index();
        final String method = Calls.defaultMethod(type, member, t -> {
            final int c = ix.classAt(t);
            return c < 0 ? List.of() : Calls.supers(ix.superclass(c), ix.interfaces(c));
        }, t -> ix.methodAt(t + "." + member) >= 0);
        return method == null || ix.is(ix.methodAt(method), JarIndex.ABSTRACT) ? null : method;
    }

    /**
     * The leaf overrides a virtual call to a method returning a {@code String} or an {@code int}
     * may run among the JAR's classes and lambdas.
     *
     * @param callee the method as referenced, {@code owner.name+descriptor}
     * @return the overrides, or {@code null} if none
     */
    public Overrides overrides(String callee) {
        if (!callee.endsWith(")Ljava/lang/String;") && !callee.endsWith(")I")) {
            return null;
        }
        if (overrides.containsKey(callee)) {
            return overrides.get(callee);
        }
        final int dot = callee.lastIndexOf('.', callee.indexOf('('));
        final String member = callee.substring(dot + 1);
        final JarIndex ix = index();
        Overrides result = null;
        final int owner = ix.classAt(callee.substring(0, dot));
        if (owner >= 0) {
            final Set<String> methods = new TreeSet<>();
            boolean complete = true;
            // the class and its subtypes, each once
            final IntList types = new IntList();
            types.addDistinct(owner);
            for (int i = 0; i < types.size(); i++) {
                final int c = types.get(i);
                final IntList direct = subtypes().get(ix.className(c));
                for (int k = 0; direct != null && k < direct.size(); k++) {
                    types.addDistinct(direct.get(k));
                }
                if (!ix.isInstantiable(c)) {
                    continue;
                }
                final String m = implementation(ix.className(c), member);
                if (m != null && isLeaf(m)) {
                    methods.add(m);
                } else {
                    complete = false;
                }
            }
            final Set<Integer> visited = new HashSet<>();
            for (int i = 0; i < types.size(); i++) {
                visited.add(types.get(i));
            }
            for (LambdaClass l : ix.lambdas()) {
                final String m = visited.contains(ix.classAt(l.type())) ? implementation(l.name(), member) : null;
                if (m != null && isLeaf(m)) {
                    methods.add(m);
                }
            }
            // over all JARs: one of another may be what the call is on
            result = methods.isEmpty() ? null
                    : new Overrides(List.copyOf(methods), complete && program().runOnly(callee, methods));
        }
        overrides.put(callee, result);
        return result;
    }

    /** The positions of the classes extending or implementing each class directly, by its name. */
    private Map<String, IntList> subtypes() {
        if (subtypes == null) {
            final JarIndex ix = index();
            final Map<String, IntList> result = new HashMap<>();
            for (int c = 0; c < ix.classCount(); c++) {
                final String superclass = ix.superclass(c);
                if (superclass != null) {
                    result.computeIfAbsent(superclass, k -> new IntList()).add(c);
                }
                for (String i : ix.interfaces(c)) {
                    result.computeIfAbsent(i, k -> new IntList()).add(c);
                }
            }
            subtypes = result;
        }
        return subtypes;
    }

    /** Whether a class's direct superclass is {@code superclass}, e.g. an enum constant with a body. */
    public boolean subclassOf(String type, String superclass) {
        final int c = index().classAt(type);
        return c >= 0 && superclass.equals(index().superclass(c));
    }

    /** A class's static initializer's code elements, empty if it has none or isn't read. */
    public List<CodeElement> staticInitializer(String owner) {
        final ClassModel cm = classModel(owner);
        if (cm != null) {
            for (MethodModel mm : cm.methods()) {
                if (mm.methodName().stringValue().equals("<clinit>") && mm.code().isPresent()) {
                    return mm.code().get().elementList();
                }
            }
        }
        return List.of();
    }

    /** Finds a method model by internal owner and {@code name+descriptor}, or {@code null}. */
    public MethodModel findMethod(String owner, String member) {
        final ClassModel cm = classModel(owner);
        if (cm == null) {
            return null;
        }
        for (MethodModel mm : cm.methods()) {
            final String name = mm.methodName().stringValue();
            if (member.startsWith(name)) {
                final String desc = mm.methodType().stringValue();
                if (member.length() == name.length() + desc.length()
                        && member.regionMatches(name.length(), desc, 0, desc.length())) {
                    return mm;
                }
            }
        }
        return null;
    }

    /** The class's source file, with its package path, or derived from the internal class name. */
    public static String sourceFile(ClassModel cm, String className) {
        final int slash = className.lastIndexOf('/');
        final String pkg = slash < 0 ? "" : className.substring(0, slash + 1);
        final String sf = cm.findAttribute(Attributes.sourceFile())
                .map(a -> a.sourceFile().stringValue())
                .orElse(null);
        return sf != null ? pkg + sf : className + ".java";
    }

    /**
     * The method a method reference created by {@code LambdaMetafactory} calls, e.g. for {@code
     * SHA256Digest::new}, or {@code null} for lambdas and other dynamic calls.
     *
     * @param id the invokedynamic instruction
     * @param method the enclosing method, {@code owner.name+descriptor}
     * @return the method, or {@code null}
     */
    public static CalledMethod referencedMethod(InvokeDynamicInstruction id, String method) {
        final DirectMethodHandleDesc bootstrap = id.bootstrapMethod();
        if (!bootstrap.owner().descriptorString().equals("Ljava/lang/invoke/LambdaMetafactory;")
                || !bootstrap.methodName().equals("metafactory") && !bootstrap.methodName().equals("altMetafactory")
                || id.bootstrapArgs().size() < 2
                || !(id.bootstrapArgs().get(1) instanceof DirectMethodHandleDesc target)) {
            return null;
        }
        final boolean isStatic;
        switch (target.kind()) {
            case STATIC, INTERFACE_STATIC -> isStatic = true;
            case VIRTUAL, INTERFACE_VIRTUAL, SPECIAL, INTERFACE_SPECIAL, CONSTRUCTOR -> isStatic = false;
            default -> {
                return null;
            }
        }
        final String owner = GraphFacts.internalName(target);
        if (target.methodName().startsWith("lambda$") && method.startsWith(owner)
                && method.charAt(owner.length()) == '.') {
            return null;
        }
        return new CalledMethod.Named(owner,
                target.kind() == DirectMethodHandleDesc.Kind.CONSTRUCTOR ? "<init>" : target.methodName(),
                target.lookupDescriptor(), isStatic);
    }
}
