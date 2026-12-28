package io.github.aloubyansky.cryptid.program;

import java.io.IOException;
import java.lang.constant.DirectMethodHandleDesc;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Consumer;
import java.util.function.Predicate;
import java.util.stream.Stream;

import io.smallrye.classfile.Annotation;
import io.smallrye.classfile.AnnotationElement;
import io.smallrye.classfile.AnnotationValue;
import io.smallrye.classfile.Attributes;
import io.smallrye.classfile.ClassFile;
import io.smallrye.classfile.ClassModel;
import io.smallrye.classfile.CodeElement;
import io.smallrye.classfile.FieldModel;
import io.smallrye.classfile.MethodModel;
import io.smallrye.classfile.Opcode;
import io.smallrye.classfile.attribute.RuntimeInvisibleAnnotationsAttribute;
import io.smallrye.classfile.attribute.RuntimeInvisibleParameterAnnotationsAttribute;
import io.smallrye.classfile.attribute.RuntimeVisibleAnnotationsAttribute;
import io.smallrye.classfile.attribute.RuntimeVisibleParameterAnnotationsAttribute;
import io.smallrye.classfile.constantpool.ClassEntry;
import io.smallrye.classfile.constantpool.PoolEntry;
import io.smallrye.classfile.extras.reflect.AccessFlag;
import io.smallrye.classfile.instruction.FieldInstruction;
import io.smallrye.classfile.instruction.InvokeDynamicInstruction;
import io.smallrye.classfile.instruction.InvokeInstruction;

/**
 * Parsed class models and structural indexes for a set of classes (typically one JAR).
 *
 * <p>
 * Separates classfile parsing and Phase A structural extraction ({@link #classInfos},
 * {@link #declarations}, {@link #missingReferences}, {@link #graphFacts}, {@link #methodsCalling})
 * from interpretation's mutable state. The heavier instruction-level index needed for
 * closures and interpretation ({@code fieldsRead}, {@code fieldWriters}, {@code methodsCalled},
 * {@code leaves}, {@code mapPutters}) is built lazily on first use, so Phase A pays zero indexing
 * or allocation cost for it.
 *
 * <p>
 * The models are kept as long as this is, in a form that unpacks what's asked of it: a walk over all
 * code leaves them unpacked, several times the class files' size, so each class walked is
 * {@linkplain #repack packed} again.
 */
public final class JarModels {

    private static final ClassFile CLASS_FILE = ClassFile.of();
    /** The contracts of the JDK's maps. */
    public static final MapContracts MAPS = MapContracts.load();

    /**
     * The methods a virtual call may run among the parsed classes.
     *
     * @param methods the methods, each reading no field and calling nothing ({@link #isLeaf})
     * @param complete whether each class the call may run on resolves to one of them, so that
     *        nothing else runs among the parsed classes
     */
    public record Overrides(List<String> methods, boolean complete) {
    }

    private final List<ClassModel> classes = new ArrayList<>();
    /** The class files of {@link #classes}, at the same indexes; the models hold the same arrays. */
    private final List<byte[]> classFiles = new ArrayList<>();
    /** internal class name -> its model */
    private final Map<String, ClassModel> classModels = new HashMap<>();

    /** Number of classes already indexed into the interpretation tables below. */
    private int indexedCount;
    private final Set<String> exactMethods = new HashSet<>();
    private final Set<String> dispatchable = new HashSet<>();
    private final Set<String> leaves = new HashSet<>();
    private final Set<String> enumConstantFields = new HashSet<>();
    private final Set<String> privateArrayFields = new HashSet<>();
    private final Map<String, Set<String>> fieldsRead = new HashMap<>();
    private final Map<String, List<String>> fieldWriters = new HashMap<>();
    /** Constructor -> the constructors of its class and direct subclasses that call one like it, usually on {@code this}. */
    private final Map<String, Set<String>> delegating = new HashMap<>();
    private final Map<String, List<String>> arrayFieldReaders = new HashMap<>();
    private final Map<String, Set<String>> methodsCalled = new HashMap<>();
    private final Map<String, List<String>> mapPutters = new HashMap<>();

    /** class -> the parsed classes extending or implementing it directly; built on first use. */
    private Map<String, List<String>> subtypes;
    /** method as referenced, {@code owner.name+descriptor} -> what a virtual call to it may run. */
    private final Map<String, Overrides> overrides = new HashMap<>();

    /**
     * Reads the base-version classes of a JAR into a new {@link JarModels}.
     *
     * @param jar the JAR
     * @param jars the JAR cache
     * @return the parsed models
     */
    public static JarModels of(Path jar, JarCache jars) {
        final JarModels m = new JarModels();
        m.addJar(jar, jars);
        return m;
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
     * @param bytes the class file's bytes; one that can't be parsed is skipped
     */
    public void addClassFile(byte[] bytes) {
        final ClassModel cm;
        try {
            cm = CLASS_FILE.parse(bytes);
        } catch (RuntimeException e) {
            return; // not a parseable class file
        }
        classes.add(cm);
        classFiles.add(bytes);
        final String className = cm.thisClass().asInternalName();
        classModels.putIfAbsent(className, cm);
        subtypes = null;
        if (!overrides.isEmpty()) {
            overrides.clear();
        }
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

    /** The parsed classes in the order added. */
    public List<ClassModel> classes() {
        return classes;
    }

    /** Returns the parsed model of a class, or {@code null} if not read. */
    public ClassModel classModel(String internalName) {
        return classModels.get(internalName);
    }

    /** Whether a class (by internal name) is among the parsed classes. */
    public boolean hasClass(String internalName) {
        return classModels.containsKey(internalName);
    }

    /**
     * Returns the superclass, interfaces and declared methods of every class read, for resolving
     * called methods to their declaring class and calls through supertypes to their overrides.
     *
     * @return class infos by internal class name
     */
    public Map<String, ClassInfo> classInfos() {
        final Map<String, ClassInfo> result = new HashMap<>(classes.size() * 4 / 3 + 1);
        for (ClassModel cm : classes) {
            final String className = cm.thisClass().asInternalName();
            final boolean finalClass = cm.flags().has(AccessFlag.FINAL);
            final List<MethodModel> ms = cm.methods();
            final Set<String> methods = new HashSet<>(ms.size() * 4 / 3 + 1);
            final Set<String> exact = new HashSet<>();
            for (MethodModel mm : ms) {
                final String name = mm.methodName().stringValue();
                final String member = name + mm.methodType().stringValue();
                methods.add(member);
                if (isExactMethod(finalClass, mm, name)) {
                    exact.add(member);
                }
            }
            final List<ClassEntry> ifaces = cm.interfaces();
            final List<String> ifaceNames;
            if (ifaces.isEmpty()) {
                ifaceNames = List.of();
            } else {
                final List<String> list = new ArrayList<>(ifaces.size());
                for (ClassEntry ce : ifaces) {
                    list.add(ce.asInternalName());
                }
                ifaceNames = List.copyOf(list);
            }
            result.put(className, new ClassInfo(
                    cm.superclass().map(ClassEntry::asInternalName).orElse(null),
                    ifaceNames, Set.copyOf(methods), Set.copyOf(exact)));
        }
        return result;
    }

    private static boolean isExactMethod(boolean finalClass, MethodModel mm, String name) {
        return !name.startsWith("<") && (finalClass || mm.flags().has(AccessFlag.STATIC)
                || mm.flags().has(AccessFlag.PRIVATE) || mm.flags().has(AccessFlag.FINAL));
    }

    /**
     * Returns the declarations of the classes read, with the annotations of interest.
     *
     * @param ofInterest tests an annotation type's binary name; others are left out
     * @param allMethods whether to include every class and method; otherwise only classes and
     *        methods with an annotation of interest, on them or on a parameter
     * @return the declarations, in class order
     */
    public List<ClassDeclaration> declarations(Predicate<String> ofInterest, boolean allMethods) {
        final List<ClassDeclaration> result = new ArrayList<>();
        for (ClassModel cm : classes) {
            final List<AnnotationInstance> classAnnotations = annotations(
                    cm.findAttribute(Attributes.runtimeVisibleAnnotations())
                            .map(RuntimeVisibleAnnotationsAttribute::annotations).orElse(List.of()),
                    cm.findAttribute(Attributes.runtimeInvisibleAnnotations())
                            .map(RuntimeInvisibleAnnotationsAttribute::annotations).orElse(List.of()),
                    ofInterest);
            final List<MethodDeclaration> methods = new ArrayList<>();
            for (MethodModel mm : cm.methods()) {
                final List<AnnotationInstance> annotations = annotations(
                        mm.findAttribute(Attributes.runtimeVisibleAnnotations())
                                .map(RuntimeVisibleAnnotationsAttribute::annotations).orElse(List.of()),
                        mm.findAttribute(Attributes.runtimeInvisibleAnnotations())
                                .map(RuntimeInvisibleAnnotationsAttribute::annotations).orElse(List.of()),
                        ofInterest);
                final List<List<Annotation>> visible = mm.findAttribute(Attributes.runtimeVisibleParameterAnnotations())
                        .map(RuntimeVisibleParameterAnnotationsAttribute::parameterAnnotations).orElse(List.of());
                final List<List<Annotation>> invisible = mm.findAttribute(Attributes.runtimeInvisibleParameterAnnotations())
                        .map(RuntimeInvisibleParameterAnnotationsAttribute::parameterAnnotations).orElse(List.of());
                final int paramCount = Math.max(visible.size(), invisible.size());
                List<List<AnnotationInstance>> parameters = List.of();
                boolean anyParameter = false;
                if (paramCount > 0) {
                    parameters = new ArrayList<>(paramCount);
                    for (int p = 0; p < paramCount; p++) {
                        final List<AnnotationInstance> pa = annotations(
                                p < visible.size() ? visible.get(p) : List.of(),
                                p < invisible.size() ? invisible.get(p) : List.of(), ofInterest);
                        anyParameter |= !pa.isEmpty();
                        parameters.add(pa);
                    }
                }
                if (allMethods || !annotations.isEmpty() || anyParameter) {
                    methods.add(new MethodDeclaration(mm.methodName().stringValue() + mm.methodType().stringValue(),
                            mm.flags().flagsMask(), annotations, anyParameter ? parameters : List.of()));
                }
            }
            if (allMethods || !classAnnotations.isEmpty() || !methods.isEmpty()) {
                result.add(new ClassDeclaration(cm.thisClass().asInternalName(), cm.flags().flagsMask(), classAnnotations,
                        methods));
            }
        }
        return result;
    }

    private static List<AnnotationInstance> annotations(List<Annotation> visible,
            List<Annotation> invisible, Predicate<String> ofInterest) {
        if (visible.isEmpty() && invisible.isEmpty()) {
            return List.of();
        }
        List<AnnotationInstance> result = null;
        result = collectAnnotations(visible, ofInterest, result);
        result = collectAnnotations(invisible, ofInterest, result);
        return result == null ? List.of() : result;
    }

    private static List<AnnotationInstance> collectAnnotations(List<Annotation> list, Predicate<String> ofInterest,
            List<AnnotationInstance> result) {
        for (Annotation a : list) {
            final String type = binaryName(a.className().stringValue());
            if (!ofInterest.test(type)) {
                continue;
            }
            final Map<String, Object> values = new LinkedHashMap<>();
            for (AnnotationElement e : a.elements()) {
                final Object v = value(e.value());
                if (v != null) {
                    values.put(e.name().stringValue(), v);
                }
            }
            if (result == null) {
                result = new ArrayList<>(2);
            }
            result.add(new AnnotationInstance(type, values));
        }
        return result;
    }

    /** An annotation element's value, or {@code null} for a nested annotation. */
    private static Object value(AnnotationValue v) {
        if (v instanceof AnnotationValue.OfString s) {
            return s.stringValue();
        } else if (v instanceof AnnotationValue.OfConstant c) {
            return c.resolvedValue();
        } else if (v instanceof AnnotationValue.OfEnum e) {
            return binaryName(e.className().stringValue()) + "." + e.constantName().stringValue();
        } else if (v instanceof AnnotationValue.OfClass c) {
            return binaryName(c.className().stringValue());
        } else if (v instanceof AnnotationValue.OfArray a) {
            final List<Object> values = new ArrayList<>(a.values().size());
            for (AnnotationValue element : a.values()) {
                final Object o = value(element);
                if (o != null) {
                    values.add(o);
                }
            }
            return values;
        }
        return null;
    }

    /** The binary name of a type descriptor, e.g. {@code Ljakarta/ws/rs/GET;}: {@code jakarta.ws.rs.GET}. */
    private static String binaryName(String descriptor) {
        return stripDescriptor(descriptor).replace('/', '.');
    }

    /** Strips leading {@code L} and trailing {@code ;} from an object descriptor if present. */
    public static String stripDescriptor(String descriptor) {
        return descriptor.startsWith("L") && descriptor.endsWith(";")
                ? descriptor.substring(1, descriptor.length() - 1)
                : descriptor;
    }

    /**
     * Returns the classes the classes read reference, in their constant pools, that are neither
     * among them nor known, e.g. in no analyzed artifact and not the JDK's: where finding
     * what can't run starts.
     *
     * @param known whether a class is known to exist, by internal name; asked once per name
     * @return internal name of a class read -> the unknown classes it references, sorted; empty if
     *         none
     */
    public Map<String, Set<String>> missingReferences(Predicate<String> known) {
        final Map<String, Boolean> answers = new HashMap<>();
        final Map<String, Set<String>> result = new TreeMap<>();
        for (ClassModel cm : classes) {
            String className = null;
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
                if (classModels.containsKey(name)) {
                    continue;
                }
                Boolean k = answers.get(name);
                if (k == null) {
                    k = known.test(name);
                    answers.put(name, k);
                }
                if (!k) {
                    if (className == null) {
                        className = cm.thisClass().asInternalName();
                    }
                    result.computeIfAbsent(className, c -> new TreeSet<>()).add(name);
                }
            }
        }
        return result;
    }

    /**
     * Returns what every method of every class read calls and instantiates, for the call graph.
     *
     * @return the facts of every method, in class then method order
     */
    public List<MethodFacts> graphFacts() {
        final List<MethodFacts> result = new ArrayList<>();
        for (ClassModel cm : classes) {
            final String className = cm.thisClass().asInternalName();
            for (MethodModel mm : cm.methods()) {
                result.add(GraphFacts.of(className, mm));
            }
        }
        return result;
    }

    /**
     * Finds the methods with a call, or a method reference, that a test accepts, from the
     * instructions alone, without interpreting anything.
     *
     * @param test tests a call
     * @return the methods, {@code owner.name+descriptor}
     */
    public Set<String> methodsCalling(Predicate<CalledMethod> test) {
        return methodsCalling(Map.of(Boolean.TRUE, test)).getOrDefault(Boolean.TRUE, Set.of());
    }

    /**
     * Finds the methods with a call, or a method reference, that each of several tests accepts, in
     * one walk over the instructions.
     *
     * @param <K> the tests' keys
     * @param tests tests of a call, by key
     * @return the methods each test accepts a call of, {@code owner.name+descriptor}, by the
     *         test's key; a test accepting none has no entry
     */
    public <K> Map<K, Set<String>> methodsCalling(Map<K, Predicate<CalledMethod>> tests) {
        final Map<K, Set<String>> result = new HashMap<>();
        final List<Map.Entry<K, Predicate<CalledMethod>>> all = List.copyOf(tests.entrySet());
        final List<Map.Entry<K, Predicate<CalledMethod>>> left = new ArrayList<>(all.size());
        for (int i = 0; i < classes.size(); i++) {
            final ClassModel cm = classes.get(i);
            final String className = cm.thisClass().asInternalName();
            for (MethodModel mm : cm.methods()) {
                if (mm.code().isEmpty()) {
                    continue;
                }
                final String method = className + "." + mm.methodName().stringValue() + mm.methodType().stringValue();
                // the tests not yet accepting a call of this method
                left.clear();
                left.addAll(all);
                for (CodeElement el : mm.code().get()) {
                    CalledMethod called = null;
                    if (el instanceof InvokeInstruction ii) {
                        called = new CalledMethod.Named(ii.owner().asInternalName(), ii.name().stringValue(),
                                ii.type().stringValue(), ii.opcode() == Opcode.INVOKESTATIC);
                    } else if (el instanceof InvokeDynamicInstruction id) {
                        called = referencedMethod(id, method);
                    }
                    if (called == null) {
                        continue;
                    }
                    for (Iterator<Map.Entry<K, Predicate<CalledMethod>>> it = left.iterator(); it.hasNext();) {
                        final Map.Entry<K, Predicate<CalledMethod>> t = it.next();
                        if (t.getValue().test(called)) {
                            result.computeIfAbsent(t.getKey(), k -> new HashSet<>()).add(method);
                            it.remove();
                        }
                    }
                    if (left.isEmpty()) {
                        break;
                    }
                }
            }
            repack(i);
        }
        return result;
    }

    /** Lazily indexes any newly added classes for closures and interpretation. */
    public void ensureIndexed() {
        while (indexedCount < classes.size()) {
            indexClass(classes.get(indexedCount));
            repack(indexedCount);
            indexedCount++;
        }
    }

    /**
     * Replaces a class's model with a new one of the same bytes, dropping what a walk over its code
     * unpacked: constants, instructions' labels, attributes. Most classes are never interpreted, and
     * those that are unpack the methods asked for again. Models handed out before stay valid.
     *
     * @param index the class's index in {@link #classes}
     */
    private void repack(int index) {
        final ClassModel unpacked = classes.get(index);
        final ClassModel packed = CLASS_FILE.parse(classFiles.get(index));
        classes.set(index, packed);
        // unless another copy of the class came first
        classModels.replace(packed.thisClass().asInternalName(), unpacked, packed);
    }

    private void indexClass(ClassModel cm) {
        final String className = cm.thisClass().asInternalName();
        for (FieldModel fm : cm.fields()) {
            final boolean isEnum = fm.flags().has(AccessFlag.ENUM);
            final boolean isPrivArray = fm.flags().has(AccessFlag.PRIVATE) && fm.fieldType().stringValue().startsWith("[");
            if (isEnum || isPrivArray) {
                final String fieldKey = className + "." + fm.fieldName().stringValue();
                if (isEnum) {
                    enumConstantFields.add(fieldKey);
                }
                if (isPrivArray) {
                    privateArrayFields.add(fieldKey);
                }
            }
        }
        final boolean finalClass = cm.flags().has(AccessFlag.FINAL);
        final String ownReturnSuffix = ")L" + className + ";";
        for (MethodModel mm : cm.methods()) {
            final String name = mm.methodName().stringValue();
            final String descriptor = mm.methodType().stringValue();
            final String method = className + "." + name + descriptor;
            final boolean exact = isExactMethod(finalClass, mm, name);
            if (exact) {
                exactMethods.add(method);
            }
            if (mm.code().isEmpty()) {
                continue;
            }
            if (!exact && !name.startsWith("<")
                    && (descriptor.endsWith(")Ljava/lang/String;") || descriptor.endsWith(")I")
                    // and a builder's setters, which may return their receiver
                            || descriptor.endsWith(ownReturnSuffix))) {
                dispatchable.add(method);
            }
            Set<String> reads = null;
            Set<String> invoked = null;
            Set<String> mapFields = null;
            boolean puts = false;
            boolean dynamic = false;
            for (CodeElement el : mm.code().get()) {
                if (el instanceof InvokeDynamicInstruction) {
                    dynamic = true;
                } else if (el instanceof FieldInstruction fi) {
                    final String key = fi.owner().asInternalName() + "." + fi.name().stringValue();
                    switch (fi.opcode()) {
                        case GETSTATIC, GETFIELD -> {
                            if (reads == null) {
                                reads = new HashSet<>();
                            }
                            reads.add(key);
                            final String type = fi.typeSymbol().descriptorString();
                            if (type.startsWith("[")) {
                                arrayFieldReaders.computeIfAbsent(key, k -> new ArrayList<>()).add(method);
                            }
                            if (type.startsWith("L") && MAPS.owners().contains(type.substring(1, type.length() - 1))) {
                                if (mapFields == null) {
                                    mapFields = new HashSet<>();
                                }
                                mapFields.add(key);
                            }
                        }
                        default -> fieldWriters.computeIfAbsent(key, k -> new ArrayList<>()).add(method);
                    }
                } else if (el instanceof InvokeInstruction ii) {
                    final String owner = ii.owner().asInternalName();
                    final String calleeName = ii.name().stringValue();
                    final String calleeDesc = ii.type().stringValue();
                    if (invoked == null) {
                        invoked = new HashSet<>();
                    }
                    invoked.add(owner + "." + calleeName + calleeDesc);
                    if (name.equals("<init>") && calleeName.equals("<init>") && (owner.equals(className)
                            || cm.superclass().isPresent() && owner.equals(cm.superclass().get().asInternalName()))) {
                        delegating.computeIfAbsent(owner + "." + calleeName + calleeDesc, k -> new LinkedHashSet<>())
                                .add(method);
                    }
                    final MapContracts.Method c = MAPS.match(owner, calleeName, calleeDesc);
                    puts |= c != null && c.kind() == MapContracts.Kind.put;
                }
            }
            if (reads != null) {
                fieldsRead.put(method, reads);
            }
            if (invoked != null) {
                methodsCalled.put(method, invoked);
            }
            if (reads == null && invoked == null && !dynamic) {
                leaves.add(method);
            }
            if (puts && mapFields != null) {
                for (String field : mapFields) {
                    mapPutters.computeIfAbsent(field, k -> new ArrayList<>()).add(method);
                }
            }
        }
    }

    /** Whether {@code method} can only be executed by a single implementation (static, private, final, or final class). */
    public boolean isExact(String method) {
        ensureIndexed();
        return exactMethods.contains(method);
    }

    /** Whether {@code method} is a non-exact String/int/builder method dispatchable by receiver class. */
    public boolean isDispatchable(String method) {
        ensureIndexed();
        return dispatchable.contains(method);
    }

    /** Whether {@code method} reads no field and invokes nothing. */
    public boolean isLeaf(String method) {
        ensureIndexed();
        return leaves.contains(method);
    }

    /** Whether {@code fieldKey} ({@code owner.name}) is an enum constant field. */
    public boolean isEnumConstantField(String fieldKey) {
        ensureIndexed();
        return enumConstantFields.contains(fieldKey);
    }

    /** Whether {@code fieldKey} ({@code owner.name}) is a private array field. */
    public boolean isPrivateArrayField(String fieldKey) {
        ensureIndexed();
        return privateArrayFields.contains(fieldKey);
    }

    /** Methods reading {@code fieldKey} ({@code owner.name}) that put entries into maps. */
    public List<String> mapPutters(String fieldKey) {
        ensureIndexed();
        return mapPutters.getOrDefault(fieldKey, List.of());
    }

    /** Methods storing into {@code fieldKey} ({@code owner.name}). */
    public List<String> fieldWriters(String fieldKey) {
        ensureIndexed();
        return fieldWriters.getOrDefault(fieldKey, List.of());
    }

    /**
     * The calls all methods make to methods of classes this model hasn't read that return a value.
     *
     * @return the called methods, {@code owner.name+descriptor} as referenced
     */
    public Set<String> externalCalls() {
        ensureIndexed();
        return externalCalls(methodsCalled.keySet());
    }

    /**
     * The calls some methods make to methods of classes this model hasn't read that return a value.
     *
     * @param methods methods, {@code owner.name+descriptor}, e.g. a {@link #closure}
     * @return the called methods, {@code owner.name+descriptor} as referenced
     */
    public Set<String> externalCalls(Collection<String> methods) {
        ensureIndexed();
        final Set<String> result = new HashSet<>();
        for (String m : methods) {
            final Set<String> callees = methodsCalled.get(m);
            if (callees == null) {
                continue;
            }
            for (String callee : callees) {
                if (!callee.endsWith(")V") && !classModels.containsKey(callee.substring(0, callee.indexOf('.')))) {
                    result.add(callee);
                }
            }
        }
        return result;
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
        ensureIndexed();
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
        final Set<String> reads = fieldsRead.get(method);
        if (reads != null) {
            for (String field : reads) {
                final List<String> writers = fieldWriters.get(field);
                giveAll(writers, to);
                giveDelegating(writers, to);
                // an array in a private field is followed if none of its readers lets it leave
                if (privateArrayFields.contains(field)) {
                    giveAll(arrayFieldReaders.get(field), to);
                }
                // a map in the field gets its entries from the methods putting into it
                giveAll(mapPutters.get(field), to);
            }
        }
        final Set<String> callees = methodsCalled.get(method);
        if (callees != null) {
            for (String callee : callees) {
                final boolean exact = exactMethods.contains(callee);
                // exact methods, and those a virtual call may dispatch to by its receiver's class
                if (exact || dispatchable.contains(callee)) {
                    to.accept(callee);
                }
                // and the overrides a virtual call may run, whose results it merges
                final Overrides o = exact ? null : overrides(callee);
                if (o != null) {
                    giveAll(o.methods(), to);
                }
            }
        }
    }

    /**
     * Gives the constructors calling one of some methods on the object being constructed, {@code
     * this(...)} or {@code super(...)}, transitively: an object made by one has its field stored
     * through it. Without them the call storing it isn't found, and the field is taken to be what any
     * call stores, e.g. all rows of xmlsec's {@code JCEMapper} for each lookup.
     */
    private void giveDelegating(List<String> writers, Consumer<String> to) {
        if (writers == null) {
            return;
        }
        Set<String> seen = null;
        final Deque<String> todo = new ArrayDeque<>(writers);
        while (!todo.isEmpty()) {
            final Set<String> callers = delegating.get(todo.pop());
            if (callers == null) {
                continue;
            }
            if (seen == null) {
                seen = new HashSet<>();
            }
            for (String c : callers) {
                if (seen.add(c)) {
                    to.accept(c);
                    todo.add(c);
                }
            }
        }
    }

    private static void giveAll(List<String> methods, Consumer<String> to) {
        if (methods != null) {
            for (int i = 0; i < methods.size(); i++) {
                to.accept(methods.get(i));
            }
        }
    }

    /**
     * Returns methods with the methods calling them, transitively, from the instructions alone.
     *
     * @param methods methods, {@code owner.name+descriptor}
     * @return the methods and their callers
     */
    public Set<String> withCallers(Collection<String> methods) {
        ensureIndexed();
        // name+descriptor -> the methods calling it
        final Map<String, List<String>> callers = new HashMap<>();
        methodsCalled.forEach((caller, callees) -> {
            for (String callee : callees) {
                callers.computeIfAbsent(callee.substring(callee.lastIndexOf('.', callee.indexOf('(')) + 1),
                        k -> new ArrayList<>())
                        .add(caller);
            }
        });
        final Set<String> result = new HashSet<>(methods);
        final Deque<String> todo = new ArrayDeque<>(methods);
        while (!todo.isEmpty()) {
            final String m = todo.pop();
            final List<String> cs = callers.get(m.substring(m.lastIndexOf('.', m.indexOf('(')) + 1));
            if (cs != null) {
                for (String caller : cs) {
                    if (result.add(caller)) {
                        todo.add(caller);
                    }
                }
            }
        }
        return result;
    }

    /**
     * Resolves the concrete implementation of {@code member} ({@code name+descriptor}) on
     * {@code type} or its analyzed superclasses, or {@code null} if abstract or not found.
     */
    public String implementation(String type, String member) {
        for (String t = type; t != null;) {
            final ClassModel cm = classModels.get(t);
            if (cm == null) {
                return null;
            }
            for (MethodModel mm : cm.methods()) {
                final String name = mm.methodName().stringValue();
                if (member.startsWith(name)) {
                    final String desc = mm.methodType().stringValue();
                    if (member.length() == name.length() + desc.length()
                            && member.regionMatches(name.length(), desc, 0, desc.length())) {
                        return mm.flags().has(AccessFlag.ABSTRACT) ? null : t + "." + member;
                    }
                }
            }
            t = cm.superclass().map(ClassEntry::asInternalName).orElse(null);
        }
        return null;
    }

    /**
     * The leaf overrides a virtual call to a method returning a {@code String} or an {@code int}
     * may run among the parsed classes.
     *
     * @param callee the method as referenced, {@code owner.name+descriptor}
     * @return the overrides, or {@code null} if none
     */
    public Overrides overrides(String callee) {
        if (!callee.endsWith(")Ljava/lang/String;") && !callee.endsWith(")I")) {
            return null;
        }
        ensureIndexed();
        if (overrides.containsKey(callee)) {
            return overrides.get(callee);
        }
        final int dot = callee.lastIndexOf('.', callee.indexOf('('));
        final String owner = callee.substring(0, dot);
        final String member = callee.substring(dot + 1);
        Overrides result = null;
        if (classModels.containsKey(owner)) {
            final Set<String> methods = new TreeSet<>();
            boolean complete = true;
            final Deque<String> todo = new ArrayDeque<>(List.of(owner));
            final Set<String> seen = new HashSet<>();
            while (!todo.isEmpty()) {
                final String type = todo.pop();
                if (!seen.add(type)) {
                    continue;
                }
                todo.addAll(subtypes().getOrDefault(type, List.of()));
                final ClassModel cm = classModels.get(type);
                if (cm.flags().has(AccessFlag.ABSTRACT) || cm.flags().has(AccessFlag.INTERFACE)) {
                    continue;
                }
                final String m = implementation(type, member);
                if (m != null && leaves.contains(m)) {
                    methods.add(m);
                } else {
                    complete = false;
                }
            }
            result = methods.isEmpty() ? null : new Overrides(List.copyOf(methods), complete);
        }
        overrides.put(callee, result);
        return result;
    }

    /** The parsed classes extending or implementing each class directly. */
    private Map<String, List<String>> subtypes() {
        if (subtypes == null) {
            final Map<String, List<String>> result = new HashMap<>();
            for (ClassModel cm : classModels.values()) {
                final String name = cm.thisClass().asInternalName();
                cm.superclass().ifPresent(sc -> result.computeIfAbsent(sc.asInternalName(), k -> new ArrayList<>()).add(name));
                for (ClassEntry i : cm.interfaces()) {
                    result.computeIfAbsent(i.asInternalName(), k -> new ArrayList<>()).add(name);
                }
            }
            subtypes = result;
        }
        return subtypes;
    }

    /** Whether a class's direct superclass is {@code superclass}, e.g. an enum constant with a body. */
    public boolean subclassOf(String type, String superclass) {
        final ClassModel cm = classModels.get(type);
        return cm != null && cm.superclass().map(ClassEntry::asInternalName).orElse("").equals(superclass);
    }

    /** A class's static initializer's code elements, empty if it has none or isn't read. */
    public List<CodeElement> staticInitializer(String owner) {
        final ClassModel cm = classModels.get(owner);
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
        final ClassModel cm = classModels.get(owner);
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
