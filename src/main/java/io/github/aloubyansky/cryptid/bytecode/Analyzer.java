package io.github.aloubyansky.cryptid.bytecode;

import java.io.IOException;
import java.lang.constant.ClassDesc;
import java.lang.constant.DirectMethodHandleDesc;
import java.lang.constant.MethodTypeDesc;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.Collection;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Predicate;
import java.util.stream.Stream;

import io.smallrye.classfile.Annotation;
import io.smallrye.classfile.AnnotationElement;
import io.smallrye.classfile.AnnotationValue;
import io.smallrye.classfile.Attributes;
import io.smallrye.classfile.ClassFile;
import io.smallrye.classfile.ClassModel;
import io.smallrye.classfile.CodeElement;
import io.smallrye.classfile.CodeModel;
import io.smallrye.classfile.FieldModel;
import io.smallrye.classfile.Instruction;
import io.smallrye.classfile.Label;
import io.smallrye.classfile.MethodModel;
import io.smallrye.classfile.Opcode;
import io.smallrye.classfile.TypeKind;
import io.smallrye.classfile.attribute.RuntimeInvisibleAnnotationsAttribute;
import io.smallrye.classfile.attribute.RuntimeInvisibleParameterAnnotationsAttribute;
import io.smallrye.classfile.attribute.RuntimeVisibleAnnotationsAttribute;
import io.smallrye.classfile.attribute.RuntimeVisibleParameterAnnotationsAttribute;
import io.smallrye.classfile.constantpool.ClassEntry;
import io.smallrye.classfile.constantpool.PoolEntry;
import io.smallrye.classfile.extras.reflect.AccessFlag;
import io.smallrye.classfile.instruction.ArrayLoadInstruction;
import io.smallrye.classfile.instruction.ArrayStoreInstruction;
import io.smallrye.classfile.instruction.BranchInstruction;
import io.smallrye.classfile.instruction.ConstantInstruction;
import io.smallrye.classfile.instruction.ConvertInstruction;
import io.smallrye.classfile.instruction.DiscontinuedInstruction;
import io.smallrye.classfile.instruction.ExceptionCatch;
import io.smallrye.classfile.instruction.FieldInstruction;
import io.smallrye.classfile.instruction.InvokeDynamicInstruction;
import io.smallrye.classfile.instruction.InvokeInstruction;
import io.smallrye.classfile.instruction.LabelTarget;
import io.smallrye.classfile.instruction.LineNumber;
import io.smallrye.classfile.instruction.LoadInstruction;
import io.smallrye.classfile.instruction.LookupSwitchInstruction;
import io.smallrye.classfile.instruction.MonitorInstruction;
import io.smallrye.classfile.instruction.NewMultiArrayInstruction;
import io.smallrye.classfile.instruction.NewObjectInstruction;
import io.smallrye.classfile.instruction.NewPrimitiveArrayInstruction;
import io.smallrye.classfile.instruction.NewReferenceArrayInstruction;
import io.smallrye.classfile.instruction.OperatorInstruction;
import io.smallrye.classfile.instruction.ReturnInstruction;
import io.smallrye.classfile.instruction.StackInstruction;
import io.smallrye.classfile.instruction.StoreInstruction;
import io.smallrye.classfile.instruction.SwitchCase;
import io.smallrye.classfile.instruction.TableSwitchInstruction;
import io.smallrye.classfile.instruction.ThrowInstruction;
import io.smallrye.classfile.instruction.TypeCheckInstruction;

/**
 * Interprets the bytecode of all methods of a set of classes with {@link AVal}s, recording every
 * call site with the possible values of its receiver and arguments.
 *
 * <p>
 * Field values are analyzed flow-insensitively: a field's value is the union of all values
 * stored into it anywhere, computed to a fixpoint over all classes. That resolves constants held
 * in fields, including assignment cycles between fields.
 *
 * <p>
 * A field read on objects of known allocation sites keeps which objects it was read from: the
 * parameters stored into the field are tagged with those sites ({@link AVal.StoredParam#objects}),
 * so that they resolve through the calls that created and set up those objects, not through every
 * caller of the storing method. A read on objects that only calls to opaque methods return, e.g. a
 * {@code Map.get}, gives nothing, and is counted ({@link #unknownOriginReads}). Reads on other
 * receivers, e.g. a parameter, get the field's value over all objects.
 *
 * <p>
 * Constants a method returns reach its call sites the same way, in the same fixpoint, where the
 * call can only run that method: static, private and final methods, and methods of final classes.
 * A method returning its parameter returns the caller's argument. That resolves mapping methods,
 * e.g. {@code Signature.getInstance(javaName(alg))} with {@code javaName} a {@code switch}
 * returning algorithm names.
 */
public final class Analyzer {

    /**
     * A method's call sites and what it may return.
     *
     * @param className the class
     * @param method the method, {@code owner.name+descriptor}
     * @param sourceFile the class's source file, with its package path
     * @param calls the call sites, in bytecode order
     * @param returned what the method may return: the objects (origins of this method) and the
     *        parameters it returns; unknown for methods returning nothing or a primitive
     */
    public record MethodResult(String className, String method, String sourceFile, List<CallSite> calls, AVal returned) {
    }

    /** A method's call sites and its returned value, from one interpretation. */
    private record Interpretation(List<CallSite> calls, AVal returned) {
    }

    private final List<ClassModel> classes = new ArrayList<>();
    private final Map<String, AVal> fields = new HashMap<>();
    /** The contracts of the JDK's maps. */
    private static final MapContracts MAPS = MapContracts.load();
    /** field of a map type -> the methods reading it that store into maps: where its map gets its entries. */
    private final Map<String, List<String>> mapPutters = new HashMap<>();
    /** The calls whose order {@link CallSite#ordered} answers, or {@code null} for none. */
    private Predicate<CallSite> orderOf;
    /** Whether the guards of calls are recorded, {@link CallSite#guards}. */
    private boolean guards;
    /** What methods of other artifacts return. */
    private ExternalReturns externalReturns = ExternalReturns.NONE;
    /** While above 0, interpretations are specialized on constants: see {@link #specializedCalls}. */
    private int specializing;
    /** method and constants bound -> its interpretation specialized on them, {@code null} if it can't be */
    private final Map<String, Interpretation> specialized = new HashMap<>();
    /** The specializations being made, for recursion. */
    private final Set<String> specializingNow = new HashSet<>();
    /** In a specialization, the method whose parameters' stored fields are given constants, or {@code null}. */
    private String storedIn;
    /** The constants of {@link #storedIn}'s parameters, by index. */
    private Object[] storedBound;
    /** Enum constants' fields, {@code owner.name}. */
    private final Set<String> enumConstantFields = new HashSet<>();
    /** allocation site -> the enum constant its object is, stored into its field by the enum's static initializer */
    private final Map<Integer, StaticField> enumObjects = new HashMap<>();
    /** enum class -> its constants' ordinals, by name, read from its static initializer */
    private final Map<String, Map<String, Integer>> ordinals = new HashMap<>();
    /** switch map field, {@code owner.name} -> per ordinal of the enum it maps, the case */
    private final Map<String, Map<Integer, Integer>> switchMaps = new HashMap<>();

    /** A synthetic {@code $SwitchMap$} array an enum's {@code switch} looks its case up in, read only in specializations. */
    private record SwitchMap(String owner, String name) {
    }

    /** The objects of the analysis: allocations, what exact methods return, map entries. */
    // a lambda, not this.returns::get: a method reference would read the field now, before it's assigned below
    private final Heap heap = new Heap(m -> returnOf(m), new Heap.Tracker() {
        @Override
        public void read(int kind, int id) {
            Analyzer.this.read(key(kind, id));
        }

        @Override
        public void read(int kind, String name) {
            Analyzer.this.read(key(kind, name));
        }

        @Override
        public void changed(int kind, int id) {
            Analyzer.this.changed(key(kind, id));
        }

        @Override
        public void changed(int kind, String name) {
            Analyzer.this.changed(key(kind, name));
        }
    });
    /** method -> the constants it may return, and the parameters it may return unchanged */
    private final Map<String, AVal> returns = new HashMap<>();
    /** Methods a call runs exactly: static, private, final, or of a final class. */
    private final Set<String> exactMethods = new HashSet<>();
    /**
     * Per method, its latest interpretation by {@link #analyze}, kept while nothing it read has
     * changed since: interpreting it again would give the same.
     */
    private final Map<String, Memo> memos = new HashMap<>();
    /**
     * What the interpretation under way reads, by {@link #key}: the {@link #version} each had
     * changed at when first read; {@code null} if none is recorded.
     */
    private Map<Long, Long> reading;
    /** Counts changes to what interpretations read. */
    private long version;
    /** What interpretations read, by {@link #key} -> the {@link #version} it last changed at. */
    private final Map<Long, Long> changedAt = new HashMap<>();
    /** Names of fields and methods, numbered for {@link #key}. */
    private final Map<String, Integer> names = new HashMap<>();
    /** Kinds of what interpretations read, besides the heap's ({@link Heap#ORIGIN} and on). */
    private static final int FIELD = 1;
    private static final int RETURN = 2;
    private static final int RETURNS_RECEIVER = 3;

    /**
     * A method's latest interpretation.
     *
     * @param reads what it read, by {@link #key}, and the {@link #version} each had changed at when
     *        first read, in pairs
     * @param result its call sites and returned value
     */
    private record Memo(long[] reads, MethodResult result) {
    }

    private int nextId;
    /** Stable ids for allocation and call sites, by method and element index. */
    private final Map<String, Integer> siteIds = new HashMap<>();
    /** method -> the fields it reads, {@code owner.name} as referenced */
    private final Map<String, Set<String>> fieldsRead = new HashMap<>();
    /** method -> the methods it calls, {@code owner.name+descriptor} as referenced */
    private final Map<String, Set<String>> methodsCalled = new HashMap<>();
    /** field, {@code owner.name} as referenced -> the methods storing into it */
    private final Map<String, List<String>> fieldWriters = new HashMap<>();
    /** Private fields of array types, {@code owner.name}: only their class's code reads them. */
    private final Set<String> privateArrayFields = new HashSet<>();
    /** field of an array type, {@code owner.name} as referenced -> the methods reading it */
    private final Map<String, List<String>> arrayFieldReaders = new HashMap<>();
    /** Rounds of the last {@link #analyze}, and whether it reached its fixpoint within them. */
    private int rounds;
    private boolean converged;

    /**
     * Reads all class files under a directory.
     *
     * @param dir the directory
     * @throws IOException if a file can't be read
     */
    public void addClasses(Path dir) throws IOException {
        try (Stream<Path> s = Files.walk(dir)) {
            for (Path p : s.filter(f -> f.toString().endsWith(".class")).sorted().toList()) {
                addClass(Files.readAllBytes(p));
            }
        }
    }

    /**
     * Has the order of calls recorded, for calls a test accepts and called more than once in a
     * method: which may run after which ({@link CallSite#ordered}), for telling alternatives on
     * exclusive branches apart. Off by default, since it walks each such method's control flow.
     *
     * @param calls the calls of interest, e.g. those of specified APIs
     */
    public void recordOrderOf(Predicate<CallSite> calls) {
        this.orderOf = calls;
    }

    /**
     * Has the guards of calls recorded: the {@code String.equals} tests each call is reached
     * through with one result only ({@link CallSite#guards}), for reading registrations made in an
     * {@code if} on a parameter. Off by default, since it walks the control flow of each method
     * with such tests once per test.
     */
    public void recordGuards() {
        this.guards = true;
    }

    /**
     * Has calls to methods of other artifacts that a call runs exactly return what their summaries
     * there say, instead of nothing known. The summaries of the calls an {@link #analyze} makes
     * must be {@linkplain ExternalReturns#prepare prepared} before it, from {@link #externalCalls}.
     *
     * @param returns the summaries
     */
    public void externalReturns(ExternalReturns returns) {
        this.externalReturns = returns;
    }

    /**
     * The calls all methods make to methods of classes this analyzer hasn't read that return a
     * value: what {@link ExternalReturns#prepare} is given before {@link #analyze()}.
     *
     * @return the called methods, {@code owner.name+descriptor} as referenced
     */
    public Set<String> externalCalls() {
        return externalCalls(methodsCalled.keySet());
    }

    /**
     * The calls some methods make to methods of classes this analyzer hasn't read that return a
     * value, from the instructions alone: what {@link ExternalReturns#prepare} is given before
     * interpreting the methods.
     *
     * @param methods methods, {@code owner.name+descriptor}, e.g. a {@link #closure}
     * @return the called methods, {@code owner.name+descriptor} as referenced
     */
    public Set<String> externalCalls(Collection<String> methods) {
        final Set<String> result = new HashSet<>();
        for (String m : methods) {
            for (String callee : methodsCalled.getOrDefault(m, Set.of())) {
                if (!callee.endsWith(")V") && !analyzedClasses.contains(callee.substring(0, callee.indexOf('.')))) {
                    result.add(callee);
                }
            }
        }
        return result;
    }

    /**
     * What a method a call runs exactly returns, as its interpretation by {@link #analyze} left
     * it, for callers in other artifacts.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @return its summary, or {@code null} if no call runs it exactly or it wasn't interpreted
     */
    public AVal.Passed returnSummary(String method) {
        final AVal returned = exactMethods.contains(method) ? returns.get(method) : null;
        return returned == null ? null : returned.passed();
    }

    /**
     * Reads one class file.
     *
     * @param bytes the class file's bytes; one that can't be parsed is skipped
     */
    public void addClassFile(byte[] bytes) {
        addClass(bytes);
    }

    /**
     * Reads the base-version classes of a JAR.
     *
     * @param jar the JAR
     * @param jars the JAR cache
     */
    public void addJar(Path jar, JarCache jars) {
        for (byte[] bytes : jars.readAll(jar)) {
            addClass(bytes);
        }
    }

    /**
     * Returns the superclass, interfaces and declared methods of every class read, for resolving
     * called methods to their declaring class and calls through supertypes to their overrides.
     *
     * @return class infos by internal class name
     */
    public Map<String, ClassInfo> classInfos() {
        final Map<String, ClassInfo> result = new HashMap<>();
        for (ClassModel cm : classes) {
            final String className = cm.thisClass().asInternalName();
            final Set<String> methods = new HashSet<>();
            final Set<String> exact = new HashSet<>();
            for (MethodModel mm : cm.methods()) {
                final String member = mm.methodName().stringValue() + mm.methodType().stringValue();
                methods.add(member);
                if (exactMethods.contains(className + "." + member)) {
                    exact.add(member);
                }
            }
            result.put(className, new ClassInfo(
                    cm.superclass().map(ClassEntry::asInternalName).orElse(null),
                    cm.interfaces().stream().map(ClassEntry::asInternalName).toList(),
                    Set.copyOf(methods), Set.copyOf(exact)));
        }
        return result;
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
                final List<List<AnnotationInstance>> parameters = new ArrayList<>();
                boolean anyParameter = false;
                for (int p = 0; p < Math.max(visible.size(), invisible.size()); p++) {
                    final List<AnnotationInstance> pa = annotations(p < visible.size() ? visible.get(p) : List.of(),
                            p < invisible.size() ? invisible.get(p) : List.of(), ofInterest);
                    anyParameter |= !pa.isEmpty();
                    parameters.add(pa);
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
        final List<AnnotationInstance> result = new ArrayList<>();
        for (List<Annotation> list : List.of(visible, invisible)) {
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
                result.add(new AnnotationInstance(type, values));
            }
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
            final List<Object> values = new ArrayList<>();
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
        final String d = descriptor.startsWith("L") && descriptor.endsWith(";")
                ? descriptor.substring(1, descriptor.length() - 1)
                : descriptor;
        return d.replace('/', '.');
    }

    /**
     * Returns the classes the classes read reference, in their constant pools, that are neither
     * among them nor known, e.g. in no analyzed artifact and not the JDK's: where {@link
     * Availability} starts.
     *
     * @param known whether a class is known to exist, by internal name; asked once per name
     * @return internal name of a class read -> the unknown classes it references, sorted; empty if
     *         none
     */
    public Map<String, Set<String>> missingReferences(Predicate<String> known) {
        final Set<String> own = new HashSet<>();
        for (ClassModel cm : classes) {
            own.add(cm.thisClass().asInternalName());
        }
        final Map<String, Boolean> answers = new HashMap<>();
        final Map<String, Set<String>> result = new TreeMap<>();
        for (ClassModel cm : classes) {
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
                if (own.contains(name)) {
                    continue;
                }
                Boolean k = answers.get(name);
                if (k == null) {
                    k = known.test(name);
                    answers.put(name, k);
                }
                if (!k) {
                    result.computeIfAbsent(cm.thisClass().asInternalName(), c -> new TreeSet<>()).add(name);
                }
            }
        }
        return result;
    }

    /**
     * Returns what every method of every class read calls and instantiates, for the call graph.
     * Read from the instructions, so it doesn't depend on {@link #analyze}.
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

    private void addClass(byte[] bytes) {
        final ClassModel cm;
        try {
            cm = ClassFile.of().parse(bytes);
        } catch (RuntimeException e) {
            return; // not a parseable class file
        }
        classes.add(cm);
        final String className = cm.thisClass().asInternalName();
        analyzedClasses.add(className);
        for (FieldModel fm : cm.fields()) {
            if (fm.flags().has(AccessFlag.ENUM)) {
                enumConstantFields.add(className + "." + fm.fieldName().stringValue());
            }
            if (fm.flags().has(AccessFlag.PRIVATE) && fm.fieldType().stringValue().startsWith("[")) {
                privateArrayFields.add(className + "." + fm.fieldName().stringValue());
            }
        }
        classModels.putIfAbsent(className, cm);
        subtypes = null;
        overrides.clear();
        final boolean finalClass = cm.flags().has(AccessFlag.FINAL);
        for (MethodModel mm : cm.methods()) {
            final String name = mm.methodName().stringValue();
            final String method = className + "." + name + mm.methodType().stringValue();
            if (!name.startsWith("<") && (finalClass || mm.flags().has(AccessFlag.STATIC)
                    || mm.flags().has(AccessFlag.PRIVATE) || mm.flags().has(AccessFlag.FINAL))) {
                exactMethods.add(method);
            }
            final String descriptor = mm.methodType().stringValue();
            if (mm.code().isPresent() && !exactMethods.contains(method) && !name.startsWith("<")
                    && (descriptor.endsWith(")Ljava/lang/String;") || descriptor.endsWith(")I")
                    // and a builder's setters, which may return their receiver
                            || descriptor.endsWith(")L" + className + ";"))) {
                dispatchable.add(method);
            }
            if (mm.code().isEmpty()) {
                continue;
            }
            final Set<String> reads = new HashSet<>();
            final Set<String> invoked = new HashSet<>();
            final Set<String> mapFields = new HashSet<>();
            boolean puts = false;
            boolean dynamic = false;
            for (CodeElement el : mm.code().get()) {
                dynamic |= el instanceof InvokeDynamicInstruction;
                if (el instanceof FieldInstruction fi) {
                    final String key = fi.owner().asInternalName() + "." + fi.name().stringValue();
                    switch (fi.opcode()) {
                        case GETSTATIC, GETFIELD -> {
                            reads.add(key);
                            final String type = fi.typeSymbol().descriptorString();
                            if (type.startsWith("[")) {
                                arrayFieldReaders.computeIfAbsent(key, k -> new ArrayList<>()).add(method);
                            }
                            if (type.startsWith("L") && MAPS.owners().contains(type.substring(1, type.length() - 1))) {
                                mapFields.add(key);
                            }
                        }
                        default -> fieldWriters.computeIfAbsent(key, k -> new ArrayList<>()).add(method);
                    }
                } else if (el instanceof InvokeInstruction ii) {
                    invoked.add(ii.owner().asInternalName() + "." + ii.name().stringValue() + ii.type().stringValue());
                    final MapContracts.Method c = MAPS.match(ii.owner().asInternalName(), ii.name().stringValue(),
                            ii.type().stringValue());
                    puts |= c != null && c.kind() == MapContracts.Kind.put;
                }
            }
            fieldsRead.put(method, reads);
            methodsCalled.put(method, invoked);
            if (reads.isEmpty() && invoked.isEmpty() && !dynamic) {
                leaves.add(method);
            }
            if (puts) {
                for (String field : mapFields) {
                    mapPutters.computeIfAbsent(field, k -> new ArrayList<>()).add(method);
                }
            }
        }
    }

    /**
     * Returns the methods whose interpretation the values of some methods depend on: the methods
     * themselves, the methods storing into the fields they read, and the exact methods (static,
     * private, final, or of a final class) they call, transitively. Interpreting these to a
     * fixpoint gives the methods the values interpreting all methods gives them, since field
     * values and returned constants are the only values passed between methods.
     *
     * @param roots methods, {@code owner.name+descriptor}
     * @return the closure, including the roots
     */
    public Set<String> closure(Collection<String> roots) {
        final Set<String> result = new HashSet<>(roots);
        final Deque<String> todo = new ArrayDeque<>(roots);
        while (!todo.isEmpty()) {
            final String m = todo.pop();
            for (String field : fieldsRead.getOrDefault(m, Set.of())) {
                for (String writer : fieldWriters.getOrDefault(field, List.of())) {
                    if (result.add(writer)) {
                        todo.add(writer);
                    }
                }
                // an array in a private field is followed if none of its readers lets it leave
                if (privateArrayFields.contains(field)) {
                    for (String reader : arrayFieldReaders.getOrDefault(field, List.of())) {
                        if (result.add(reader)) {
                            todo.add(reader);
                        }
                    }
                }
                // a map in the field gets its entries from the methods putting into it
                for (String putter : mapPutters.getOrDefault(field, List.of())) {
                    if (result.add(putter)) {
                        todo.add(putter);
                    }
                }
            }
            for (String callee : methodsCalled.getOrDefault(m, Set.of())) {
                // exact methods, and those a virtual call may dispatch to by its receiver's class
                if ((exactMethods.contains(callee) || dispatchable.contains(callee)) && result.add(callee)) {
                    todo.add(callee);
                }
                // and the overrides a virtual call may run, whose results it merges
                final Overrides o = exactMethods.contains(callee) ? null : overrides(callee);
                if (o != null) {
                    for (String override : o.methods()) {
                        if (result.add(override)) {
                            todo.add(override);
                        }
                    }
                }
            }
        }
        return result;
    }

    /**
     * Returns methods with the methods calling them, transitively, from the instructions alone. A
     * call counts by the called method's name and descriptor, whatever class it names, as a
     * virtual call may run an override, or an interface's implementation.
     *
     * @param methods methods, {@code owner.name+descriptor}
     * @return the methods and their callers
     */
    public Set<String> withCallers(Collection<String> methods) {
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
            for (String caller : callers.getOrDefault(m.substring(m.lastIndexOf('.', m.indexOf('(')) + 1), List.of())) {
                if (result.add(caller)) {
                    todo.add(caller);
                }
            }
        }
        return result;
    }

    /**
     * Finds the methods with a call, or a method reference, that a test accepts, from the
     * instructions alone, without interpreting anything. The calls tested have unknown receivers
     * and arguments, so only what they call can be tested. A method found may still have no such
     * call once interpreted, if the call is in code that can't run.
     *
     * @param test tests a call
     * @return the methods, {@code owner.name+descriptor}
     */
    public Set<String> methodsCalling(Predicate<CallSite> test) {
        return methodsCalling(Map.of(Boolean.TRUE, test)).getOrDefault(Boolean.TRUE, Set.of());
    }

    /**
     * Finds the methods with a call, or a method reference, that each of several tests accepts, in
     * one walk over the instructions, as {@link #methodsCalling(Predicate)} does for one.
     *
     * @param <K> the tests' keys
     * @param tests tests of a call, by key
     * @return the methods each test accepts a call of, {@code owner.name+descriptor}, by the
     *         test's key; a test accepting none has no entry
     */
    public <K> Map<K, Set<String>> methodsCalling(Map<K, Predicate<CallSite>> tests) {
        final Map<K, Set<String>> result = new HashMap<>();
        final List<Map.Entry<K, Predicate<CallSite>>> all = List.copyOf(tests.entrySet());
        final List<Map.Entry<K, Predicate<CallSite>>> left = new ArrayList<>(all.size());
        for (ClassModel cm : classes) {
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
                    CallSite cs = null;
                    if (el instanceof InvokeInstruction ii) {
                        cs = new CallSite(-1, method, "", ii.owner().asInternalName(), ii.name().stringValue(),
                                ii.type().stringValue(), ii.opcode() == Opcode.INVOKESTATIC, 0,
                                ii.typeSymbol().parameterCount());
                    } else if (el instanceof InvokeDynamicInstruction id) {
                        cs = methodReference(id, method, "", -1, 0);
                    }
                    if (cs == null) {
                        continue;
                    }
                    for (Iterator<Map.Entry<K, Predicate<CallSite>>> it = left.iterator(); it.hasNext();) {
                        final Map.Entry<K, Predicate<CallSite>> t = it.next();
                        if (t.getValue().test(cs)) {
                            result.computeIfAbsent(t.getKey(), k -> new HashSet<>()).add(method);
                            it.remove();
                        }
                    }
                    if (left.isEmpty()) {
                        break;
                    }
                }
            }
        }
        return result;
    }

    /**
     * The number of rounds the last {@link #analyze} took.
     *
     * @return the rounds, at most 10
     */
    public int rounds() {
        return rounds;
    }

    /**
     * Whether the last {@link #analyze} reached its fixpoint, rather than stopping at the cap of
     * 10 rounds.
     *
     * @return {@code true} if field values and returned constants settled
     */
    public boolean converged() {
        return converged;
    }

    private final Set<String> analyzedClasses = new HashSet<>();
    /** class -> its model, for dispatch by the class a receiver's objects are */
    private final Map<String, ClassModel> classModels = new HashMap<>();
    /**
     * Methods with code, not exact, returning a {@code String} or an {@code int}, the values specs
     * read, or their own class, as a builder's setters do: a virtual call runs them where its
     * receiver's objects are of their class.
     */
    private final Set<String> dispatchable = new HashSet<>();
    /** Methods returning their receiver, as interpreted, e.g. a builder's setters. */
    private final Set<String> returnsReceiver = new HashSet<>();
    /**
     * Methods whose code reads no field and calls nothing, so that what they return depends on
     * their parameters only: the overrides a virtual call's result is merged from.
     */
    private final Set<String> leaves = new HashSet<>();
    /** class -> the analyzed classes extending or implementing it directly; built on first use, {@code null} until then */
    private Map<String, List<String>> subtypes;
    /** method as referenced, {@code owner.name+descriptor} -> what a virtual call to it may run, see {@link #overrides} */
    private final Map<String, Overrides> overrides = new HashMap<>();

    /**
     * The methods a virtual call may run among the analyzed classes.
     *
     * @param methods the methods, each {@linkplain #leaves reading no field and calling nothing}
     * @param complete whether each class the call may run on resolves to one of them, so that
     *        nothing else runs among the analyzed classes
     */
    private record Overrides(List<String> methods, boolean complete) {
    }

    /** Methods whose bytecode couldn't be interpreted, e.g. because of malformed code. */
    public int failedMethods;

    /** Interpretations of methods by {@link #analyze}, each round's counted. */
    public long interpretations;

    /**
     * Interprets all methods until field values reach a fixpoint.
     *
     * @return the call sites of every method
     */
    public List<MethodResult> analyze() {
        return analyze(null);
    }

    /**
     * Interprets a set of methods until field values reach a fixpoint. For the methods of a
     * {@link #closure}, the call sites are those interpreting all methods gives.
     *
     * @param methods the methods, {@code owner.name+descriptor}; {@code null} for all
     * @return the call sites of the methods interpreted, in class then method order
     */
    public List<MethodResult> analyze(Set<String> methods) {
        converged = false;
        rounds = 0;
        // the methods, in class then method order
        final List<ClassModel> owners = new ArrayList<>();
        final List<MethodModel> models = new ArrayList<>();
        final List<String> keys = new ArrayList<>();
        for (ClassModel cm : classes) {
            final String className = cm.thisClass().asInternalName();
            for (MethodModel mm : cm.methods()) {
                final String method = className + "." + mm.methodName().stringValue() + mm.methodType().stringValue();
                if (methods == null || methods.contains(method)) {
                    owners.add(cm);
                    models.add(mm);
                    keys.add(method);
                }
            }
        }
        // each round interprets the methods something they read changed for since their latest
        // interpretation, in an earlier analysis too: the others would give the same again
        for (int round = 0; round < 10; round++) {
            boolean dirty = false;
            for (String method : keys) {
                dirty |= stale(method);
            }
            if (!dirty) {
                converged = true;
                break;
            }
            rounds++;
            for (int i = 0; i < keys.size(); i++) {
                if (stale(keys.get(i))) {
                    interpret(owners.get(i), models.get(i), keys.get(i));
                }
            }
        }
        final List<MethodResult> results = new ArrayList<>(keys.size());
        for (String method : keys) {
            results.add(memos.get(method).result());
        }
        return results;
    }

    /** Whether a method has no interpretation, or something its latest read has changed since. */
    private boolean stale(String method) {
        final Memo m = memos.get(method);
        if (m == null) {
            return true;
        }
        final long[] reads = m.reads();
        for (int i = 0; i < reads.length; i += 2) {
            if (changedAt.getOrDefault(reads[i], 0L) > reads[i + 1]) {
                return true;
            }
        }
        return false;
    }

    /** Interprets a method of the fixpoint, recording what it read. */
    private void interpret(ClassModel cm, MethodModel mm, String method) {
        final String className = cm.thisClass().asInternalName();
        final String source = sourceFile(cm, className);
        final Map<Long, Long> outer = reading;
        reading = new HashMap<>();
        heap.forget(method);
        final List<CallSite> calls = new ArrayList<>();
        // a method without code returns what code outside the analysis gives
        AVal returned = AVal.unknown(AVal.Unknown.of(AVal.Cause.CALL, method, method, -1));
        interpretations++;
        try {
            if (mm.code().isPresent()) {
                try {
                    final Interpretation in = interpret(method, source, mm, mm.code().get());
                    calls.addAll(in.calls());
                    returned = in.returned();
                } catch (RuntimeException e) {
                    failedMethods++;
                    returned = AVal.unknown(AVal.Unknown.of(AVal.Cause.LIMIT, "failed", method, -1));
                }
            }
            heap.commit();
            final long[] reads = new long[reading.size() * 2];
            int i = 0;
            for (Map.Entry<Long, Long> e : reading.entrySet()) {
                reads[i++] = e.getKey();
                reads[i++] = e.getValue();
            }
            memos.put(method, new Memo(reads, new MethodResult(className, method, source, calls, returned)));
        } finally {
            reading = outer;
        }
        if (exactMethods.contains(method) || dispatchable.contains(method)) {
            putReturn(method, returned);
        }
        if (returned.mayBeThis() && returnsReceiver.add(method)) {
            changed(key(RETURNS_RECEIVER, method));
        }
    }

    /** What interpretations read: a kind and an id. */
    private static long key(int kind, int id) {
        return (long) kind << 40 | (id & 0xFFFFFFFFL);
    }

    /** What interpretations read: a kind and a field's or a method's name. */
    private long key(int kind, String name) {
        return key(kind, names.computeIfAbsent(name, k -> names.size()));
    }

    /** Records that something interpretations read changed. */
    private void changed(long key) {
        changedAt.put(key, ++version);
    }

    /** Records that the interpretation under way read something, as it is now. */
    private void read(long key) {
        if (reading != null && !reading.containsKey(key)) {
            reading.put(key, changedAt.getOrDefault(key, 0L));
        }
    }

    /** A field's value so far, recorded as read; {@code null} if none. */
    private AVal fieldValue(String key) {
        read(key(FIELD, key));
        return fields.get(key);
    }

    /** What a method returns so far, recorded as read; {@code null} if not known. */
    private AVal returnOf(String method) {
        read(key(RETURN, method));
        return returns.get(method);
    }

    /** Whether a method may return its receiver, recorded as read. */
    private boolean returnsReceiverRead(String method) {
        read(key(RETURNS_RECEIVER, method));
        return returnsReceiver.contains(method);
    }

    /**
     * Where allocation and call sites are, for comparing interpretations, whose ids depend on the
     * order methods are interpreted in.
     *
     * @return {@code method#element index} by site id, e.g. of an origin of an {@link AVal}
     */
    Map<Integer, String> siteKeys() {
        final Map<Integer, String> result = new HashMap<>();
        siteIds.forEach((key, id) -> result.put(id, key));
        return result;
    }

    private static String sourceFile(ClassModel cm, String className) {
        final int slash = className.lastIndexOf('/');
        final String pkg = slash < 0 ? "" : className.substring(0, slash + 1);
        return cm.findAttribute(Attributes.sourceFile())
                .map(sf -> pkg + sf.sourceFile().stringValue())
                .orElse(className + ".java");
    }

    private int siteId(String method, int index) {
        return siteIds.computeIfAbsent(method + "#" + index, k -> nextId++);
    }

    // ---- interpretation ----

    /**
     * The interpreter's frame: the locals and the operand stack. The stack keeps which entries take
     * two slots ({@code long}, {@code double}), for the instructions that move slots rather than
     * values, e.g. {@code dup2}: a property of the slot, not of the value.
     */
    private static final class State {
        AVal[] locals;
        final ArrayList<AVal> stack = new ArrayList<>();
        /** Per stack entry, whether it takes two slots. */
        final ArrayList<Boolean> wide = new ArrayList<>();
        /** Arrays created by the method that left it on the paths here, see {@link Heap#leave}; shared, replaced on change. */
        Set<Integer> left = Set.of();

        State(int locals) {
            this.locals = new AVal[Math.max(locals, 1)];
            Arrays.fill(this.locals, AVal.UNKNOWN);
        }

        State copy() {
            final State s = new State(0);
            s.locals = locals.clone();
            s.stack.addAll(stack);
            s.wide.addAll(wide);
            s.left = left;
            return s;
        }

        /**
         * Merges another path's state.
         *
         * @param sel where branches on parameters meet
         * @param at the element the paths meet at
         * @return whether anything changed
         */
        boolean merge(State o, Selection sel, int at) {
            boolean changed = false;
            if (o.locals.length > locals.length) {
                final int old = locals.length;
                locals = Arrays.copyOf(locals, o.locals.length);
                Arrays.fill(locals, old, locals.length, AVal.UNKNOWN);
                changed = true;
            }
            for (int i = 0; i < o.locals.length; i++) {
                final AVal m = sel.meet(locals[i], o.locals[i], at);
                changed |= m != locals[i];
                locals[i] = m;
            }
            for (int i = 0; i < Math.min(stack.size(), o.stack.size()); i++) {
                final AVal m = sel.meet(stack.get(i), o.stack.get(i), at);
                changed |= m != stack.get(i);
                stack.set(i, m);
                if (o.wide.get(i) && !wide.get(i)) {
                    wide.set(i, Boolean.TRUE);
                    changed = true;
                }
            }
            if (!left.containsAll(o.left)) {
                final Set<Integer> union = new HashSet<>(left);
                union.addAll(o.left);
                left = union;
                changed = true;
            }
            return changed;
        }

        /** Pushes a value taking one slot. */
        void push(AVal v) {
            push(v, false);
        }

        /** Pushes a value taking {@code size} slots. */
        void push(AVal v, int size) {
            push(v, size == 2);
        }

        void push(AVal v, boolean twoSlots) {
            stack.add(v);
            wide.add(twoSlots);
        }

        AVal pop() {
            if (stack.isEmpty()) {
                return AVal.UNKNOWN;
            }
            wide.remove(wide.size() - 1);
            return stack.remove(stack.size() - 1);
        }

        /** Whether the top entry takes two slots. */
        boolean topWide() {
            return !wide.isEmpty() && wide.get(wide.size() - 1);
        }

        AVal load(int slot) {
            return slot < locals.length ? locals[slot] : AVal.UNKNOWN;
        }

        void store(int slot, AVal v) {
            if (slot >= locals.length) {
                final int old = locals.length;
                locals = Arrays.copyOf(locals, slot + 1);
                Arrays.fill(locals, old, locals.length, AVal.UNKNOWN);
            }
            locals[slot] = v;
        }
    }

    private Interpretation interpret(String method, String source, MethodModel mm, CodeModel code) {
        return interpret(method, source, mm, code, null);
    }

    /**
     * Interprets a method, its parameters as given or, where {@code bound} has a constant, that
     * constant.
     */
    private Interpretation interpret(String method, String source, MethodModel mm, CodeModel code, Object[] bound) {
        final List<CodeElement> elements = code.elementList();
        // an enum's initializer creates its constants: objects that are all they are
        final String enumClass = method.startsWith("<clinit>", method.indexOf('.') + 1)
                && mm.parent().map(c -> c.flags().has(AccessFlag.ENUM)).orElse(false) ? method.substring(0, method.indexOf('.'))
                        : null;
        final Map<Label, Integer> labels = new HashMap<>();
        final List<int[]> handlers = new ArrayList<>();
        final int[] lines = new int[elements.size()];
        int line = 0;
        for (int i = 0; i < elements.size(); i++) {
            final CodeElement el = elements.get(i);
            if (el instanceof LabelTarget lt) {
                labels.put(lt.label(), i);
            } else if (el instanceof LineNumber ln) {
                line = ln.line();
            }
            lines[i] = line;
        }
        for (CodeElement el : elements) {
            if (el instanceof ExceptionCatch ec) {
                handlers.add(new int[] { labels.get(ec.tryStart()), labels.get(ec.tryEnd()), labels.get(ec.handler()) });
            }
        }

        final State entry = new State(8);
        final MethodTypeDesc type = mm.methodTypeSymbol();
        int slot = mm.flags().has(AccessFlag.STATIC) ? 0 : 1;
        if (slot == 1) {
            entry.store(0, AVal.SELF);
        }
        for (int p = 0; p < type.parameterCount(); p++) {
            final int size = TypeKind.from(type.parameterType(p)).slotSize();
            entry.store(slot, bound != null && p < bound.length && bound[p] != null ? boundValue(bound[p]) : AVal.param(p));
            slot += size;
        }

        // where the sides of branches on parameters meet; once they're known, a pass that merged
        // before is repeated, at most twice
        final Selection sel = new Selection(elements, labels);
        Map<Integer, CallSite> calls;
        AVal returned;
        for (int pass = 0;; pass++) {
            final State[] states = new State[elements.size()];
            states[0] = entry;
            sel.start(states);
            final Deque<Integer> work = new ArrayDeque<>();
            work.add(0);
            calls = new LinkedHashMap<>();
            // merged into by every return, from nothing yet
            returned = AVal.NONE;
            final Map<Integer, Integer> newSites = new HashMap<>();

            while (!work.isEmpty()) {
                final int start = work.poll();
                final State s = states[start].copy();
                for (int i = start; i < elements.size(); i++) {
                    final CodeElement el = elements.get(i);
                    if (i != start && el instanceof LabelTarget) {
                        flow(sel, states, work, i, s);
                        break;
                    }
                    for (int[] h : handlers) {
                        if (i >= h[0] && i < h[1]) {
                            final State hs = new State(0);
                            hs.locals = s.locals.clone();
                            hs.left = s.left;
                            hs.push(AVal.unknown(AVal.Unknown.of(AVal.Cause.OBJECT, "exception", method, lines[i])));
                            flow(sel, states, work, h[2], hs);
                        }
                    }
                    if (el instanceof LoadInstruction li) {
                        s.push(s.load(li.slot()), li.typeKind().slotSize());
                    } else if (el instanceof StoreInstruction si) {
                        s.store(si.slot(), s.pop());
                    } else if (el instanceof ConstantInstruction ci) {
                        final AVal c = constant(ci);
                        s.push(c == AVal.UNKNOWN ? AVal.unknown(AVal.Unknown.of(AVal.Cause.COMPUTED,
                                ci.opcode() == Opcode.ACONST_NULL ? "null" : "constant", method, lines[i])) : c,
                                ci.typeKind().slotSize());
                    } else if (el instanceof OperatorInstruction oi) {
                        operator(s, oi, method, lines[i]);
                    } else if (el instanceof ConvertInstruction ci) {
                        s.push(AVal.computed(List.of(s.pop()),
                                AVal.Unknown.of(AVal.Cause.COMPUTED, "conversion", method, lines[i])), ci.toType().slotSize());
                    } else if (el instanceof StackInstruction si) {
                        stack(s, si.opcode());
                    } else if (el instanceof FieldInstruction fi) {
                        field(s, fi, method, i, lines[i]);
                    } else if (el instanceof InvokeInstruction ii) {
                        invoke(s, ii, method, source, i, lines[i], calls, newSites);
                        final String name = className(previousInstruction(elements, i), ii);
                        if (name != null) {
                            s.pop();
                            s.push(AVal.constant(name));
                        }
                    } else if (el instanceof InvokeDynamicInstruction id) {
                        invokeDynamic(s, id, method, source, i, lines[i], calls);
                    } else if (el instanceof NewObjectInstruction n) {
                        final int id = siteId(method, i);
                        newSites.put(id, i);
                        heap.allocation(id, n.className().asInternalName());
                        s.push(AVal.allocated(id, n.className().asInternalName().equals(enumClass) ? null
                                : AVal.Unknown.of(AVal.Cause.OBJECT, "new " + n.className().asInternalName(), method,
                                        lines[i])));
                    } else if (el instanceof NewPrimitiveArrayInstruction n) {
                        s.pop();
                        s.push(newArray(method, i, lines[i], "[" + n.typeKind().upperBound().descriptorString(), 1));
                    } else if (el instanceof NewReferenceArrayInstruction n) {
                        s.pop();
                        s.push(newArray(method, i, lines[i], "[" + n.componentType().asSymbol().descriptorString(), 1));
                    } else if (el instanceof NewMultiArrayInstruction n) {
                        for (int d = 0; d < n.dimensions(); d++) {
                            s.pop();
                        }
                        s.push(newArray(method, i, lines[i], n.arrayType().asSymbol().descriptorString(), n.dimensions()));
                    } else if (el instanceof ArrayLoadInstruction al) {
                        final AVal switched = specializing > 0 ? switchCase(s) : null;
                        if (switched != null) {
                            s.pop();
                            s.pop();
                            s.push(switched);
                            continue;
                        }
                        final long index = s.pop().dependsOn();
                        // what the array's elements were given, any index, e.g. the algorithm in
                        // for (String alg : new String[] {"RSA", "EC"}); an index computed from
                        // parameters selects the element
                        s.push(heap.element(s.pop(), method, s.left,
                                AVal.Unknown.of(AVal.Cause.ARRAY, "element", method, lines[i])).selectedBy(index),
                                al.typeKind().slotSize());
                    } else if (el instanceof ArrayStoreInstruction as) {
                        final AVal value = s.pop();
                        s.pop();
                        heap.arrayStore(s.pop(), asStored(value, method), method);
                        s.left = heap.leave(value, false, s.left);
                    } else if (el instanceof TypeCheckInstruction tc) {
                        final AVal v = s.pop();
                        s.push(tc.opcode() == Opcode.CHECKCAST ? v
                                : AVal.computed(List.of(v),
                                        AVal.Unknown.of(AVal.Cause.COMPUTED, "instanceof", method, lines[i])));
                    } else if (el instanceof MonitorInstruction m) {
                        s.pop();
                    } else if (el instanceof BranchInstruction bi) {
                        // specialized on constants, a condition on them decides the side taken
                        final Boolean taken = specializing > 0 ? decided(bi.opcode(), s) : null;
                        switch (bi.opcode()) {
                            case GOTO, GOTO_W -> {
                            }
                            case IF_ICMPEQ, IF_ICMPNE, IF_ICMPLT, IF_ICMPGE, IF_ICMPGT, IF_ICMPLE, IF_ACMPEQ, IF_ACMPNE ->
                                sel.branch(i, s.pop().dependsOn() | s.pop().dependsOn());
                            default -> sel.branch(i, s.pop().dependsOn());
                        }
                        if (taken == null || taken) {
                            flow(sel, states, work, labels.get(bi.target()), s);
                        }
                        if (bi.opcode() == Opcode.GOTO || bi.opcode() == Opcode.GOTO_W || Boolean.TRUE.equals(taken)) {
                            i = elements.size();
                        }
                    } else if (el instanceof LookupSwitchInstruction ls) {
                        switchOn(s, i, ls.defaultTarget(), ls.cases(), sel, states, work, labels);
                        i = elements.size();
                    } else if (el instanceof TableSwitchInstruction ts) {
                        switchOn(s, i, ts.defaultTarget(), ts.cases(), sel, states, work, labels);
                        i = elements.size();
                    } else if (el instanceof ReturnInstruction r) {
                        final AVal top = s.stack.isEmpty() ? AVal.UNKNOWN : s.stack.get(s.stack.size() - 1);
                        if (r.opcode() == Opcode.ARETURN && !s.stack.isEmpty()) {
                            // returns on the sides of a branch on parameters meet at the exit
                            returned = sel.returned(returned, top);
                            heap.leave(top, false, s.left);
                        } else if (r.opcode() != Opcode.RETURN) {
                            // a primitive's value isn't summarized, the parameters it's computed from are
                            returned = returned.merge(AVal.computed(List.of(top),
                                    AVal.Unknown.of(AVal.Cause.LIMIT, "primitive", method, lines[i])));
                        }
                        i = elements.size();
                    } else if (el instanceof ThrowInstruction t) {
                        i = elements.size();
                    } else if (el instanceof DiscontinuedInstruction d) {
                        i = elements.size();
                    }
                }
            }
            if (!sel.takeGrewLate() || pass == 2) {
                break;
            }
        }
        if (orderOf != null) {
            followedBy(elements, labels, handlers, calls, orderOf);
        }
        if (guards) {
            guards(elements, labels, handlers, calls);
        }
        return new Interpretation(new ArrayList<>(calls.values()), returned);
    }

    /**
     * Records which calls with the same signature may run after each other, over the method's
     * control flow: branches, switches, fall-through and exception handlers; returns and throws end
     * a path. Only for methods calling one signature more than once, where detection asks.
     */
    private static void followedBy(List<CodeElement> elements, Map<Label, Integer> labels, List<int[]> handlers,
            Map<Integer, CallSite> calls, Predicate<CallSite> orderOf) {
        final Map<String, List<Integer>> bySignature = new HashMap<>();
        calls.forEach((i, cs) -> {
            if (orderOf.test(cs)) {
                bySignature.computeIfAbsent(cs.signature(), k -> new ArrayList<>()).add(i);
            }
        });
        if (bySignature.values().stream().allMatch(l -> l.size() < 2)) {
            return;
        }
        // the calls of interest, numbered: those whose signature is called more than once
        final List<Integer> interesting = new ArrayList<>();
        bySignature.values().stream().filter(l -> l.size() > 1).forEach(interesting::addAll);
        final Map<Integer, Integer> bit = new HashMap<>();
        interesting.forEach(i -> bit.put(i, bit.size()));
        // reach[e]: the interesting calls that may run after element e, to a fixpoint, backwards
        final int n = elements.size();
        final List<List<Integer>> successors = new ArrayList<>(n);
        final List<List<Integer>> predecessors = new ArrayList<>(n);
        for (int e = 0; e < n; e++) {
            predecessors.add(new ArrayList<>());
        }
        for (int e = 0; e < n; e++) {
            final List<Integer> succ = successors(e, elements, labels, handlers);
            successors.add(succ);
            for (int t : succ) {
                if (t >= 0 && t < n) {
                    predecessors.get(t).add(e);
                }
            }
        }
        final BitSet[] reach = new BitSet[n];
        for (int e = 0; e < n; e++) {
            reach[e] = new BitSet(bit.size());
        }
        final Deque<Integer> work = new ArrayDeque<>();
        for (int e = n - 1; e >= 0; e--) {
            work.add(e);
        }
        final BitSet queued = new BitSet(n);
        queued.set(0, n);
        while (!work.isEmpty()) {
            final int e = work.poll();
            queued.clear(e);
            final BitSet r = new BitSet(bit.size());
            for (int t : successors.get(e)) {
                if (t < 0 || t >= n) {
                    continue;
                }
                r.or(reach[t]);
                final Integer b = bit.get(t);
                if (b != null) {
                    r.set(b);
                }
            }
            if (!r.equals(reach[e])) {
                reach[e] = r;
                for (int p : predecessors.get(e)) {
                    if (!queued.get(p)) {
                        queued.set(p);
                        work.add(p);
                    }
                }
            }
        }
        for (List<Integer> same : bySignature.values()) {
            if (same.size() < 2) {
                continue;
            }
            for (int from : same) {
                final Set<Integer> after = new HashSet<>();
                for (int to : same) {
                    if (reach[from].get(bit.get(to))) {
                        after.add(calls.get(to).id);
                    }
                }
                calls.get(from).followedBy = Set.copyOf(after);
            }
        }
    }

    /** Methods with more tests than this get no guards: generated dispatch, not registrations. */
    private static final int MAX_TESTS = 64;

    /**
     * Records the guards of the method's calls: for each {@code if} on the result of {@code
     * String.equals}, the calls no path reaches without one of its outcomes, i.e. those unreachable
     * from the method's entry once that outcome's edge is cut.
     */
    private static void guards(List<CodeElement> elements, Map<Label, Integer> labels, List<int[]> handlers,
            Map<Integer, CallSite> calls) {
        // a test: an IFEQ or IFNE on what String.equals just returned
        final List<int[]> tests = new ArrayList<>();
        for (int i = 0; i < elements.size(); i++) {
            if (elements.get(i) instanceof BranchInstruction bi && (bi.opcode() == Opcode.IFEQ || bi.opcode() == Opcode.IFNE)) {
                final CallSite test = calls.get(previousInstructionIndex(elements, i));
                if (test != null && test.owner.equals("java/lang/String") && test.name.equals("equals")
                        && test.descriptor.equals("(Ljava/lang/Object;)Z")) {
                    tests.add(new int[] { i, test.id });
                }
            }
        }
        if (tests.isEmpty() || tests.size() > MAX_TESTS) {
            return;
        }
        final int n = elements.size();
        final List<List<Integer>> successors = new ArrayList<>(n);
        for (int e = 0; e < n; e++) {
            successors.add(successors(e, elements, labels, handlers));
        }
        final Map<Integer, Map<Integer, Boolean>> result = new HashMap<>();
        for (int[] t : tests) {
            final int at = t[0];
            final BranchInstruction bi = (BranchInstruction) elements.get(at);
            final int target = labels.get(bi.target());
            // IFEQ jumps when equals gave false, IFNE when it gave true
            final int whenTrue = bi.opcode() == Opcode.IFNE ? target : at + 1;
            final int whenFalse = bi.opcode() == Opcode.IFNE ? at + 1 : target;
            if (whenTrue == whenFalse) {
                continue;
            }
            for (boolean outcome : new boolean[] { true, false }) {
                // cutting this outcome's edge: what's no longer reached needs this outcome
                final BitSet reached = reach(successors, at, outcome ? whenTrue : whenFalse);
                for (Map.Entry<Integer, CallSite> c : calls.entrySet()) {
                    if (!reached.get(c.getKey())) {
                        result.computeIfAbsent(c.getKey(), k -> new HashMap<>()).put(t[1], outcome);
                    }
                }
            }
        }
        result.forEach((i, g) -> calls.get(i).guards = Map.copyOf(g));
    }

    /** The elements reached from the entry, without the edge {@code from -> to}. */
    private static BitSet reach(List<List<Integer>> successors, int from, int to) {
        final int n = successors.size();
        final BitSet reached = new BitSet(n);
        final Deque<Integer> work = new ArrayDeque<>();
        reached.set(0);
        work.add(0);
        while (!work.isEmpty()) {
            final int e = work.poll();
            for (int s : successors.get(e)) {
                if (s >= 0 && s < n && !(e == from && s == to) && !reached.get(s)) {
                    reached.set(s);
                    work.add(s);
                }
            }
        }
        return reached;
    }

    /** The index of the instruction before an element, skipping line numbers; -1 at a label or the start. */
    private static int previousInstructionIndex(List<CodeElement> elements, int i) {
        for (int j = i - 1; j >= 0; j--) {
            final CodeElement el = elements.get(j);
            if (el instanceof LabelTarget) {
                return -1;
            }
            if (el instanceof Instruction) {
                return j;
            }
        }
        return -1;
    }

    /** The elements control may pass to from an element. */
    private static List<Integer> successors(int i, List<CodeElement> elements, Map<Label, Integer> labels,
            List<int[]> handlers) {
        final List<Integer> result = new ArrayList<>();
        final CodeElement el = elements.get(i);
        for (int[] h : handlers) {
            if (i >= h[0] && i < h[1]) {
                result.add(h[2]);
            }
        }
        if (el instanceof BranchInstruction bi) {
            result.add(labels.get(bi.target()));
            if (bi.opcode() != Opcode.GOTO && bi.opcode() != Opcode.GOTO_W) {
                result.add(i + 1);
            }
        } else if (el instanceof LookupSwitchInstruction ls) {
            result.add(labels.get(ls.defaultTarget()));
            ls.cases().forEach(c -> result.add(labels.get(c.target())));
        } else if (el instanceof TableSwitchInstruction ts) {
            result.add(labels.get(ts.defaultTarget()));
            ts.cases().forEach(c -> result.add(labels.get(c.target())));
        } else if (!(el instanceof ReturnInstruction) && !(el instanceof ThrowInstruction)) {
            result.add(i + 1);
        }
        result.removeIf(Objects::isNull);
        return result;
    }

    private static void flow(Selection sel, State[] states, Deque<Integer> work, Integer target, State s) {
        if (target == null) {
            return;
        }
        if (states[target] == null) {
            states[target] = s.copy();
            work.add(target);
        } else if (states[target].merge(s, sel, target)) {
            work.add(target);
        }
    }

    /**
     * Where the sides of a method's branches on parameters meet, and which parameters the branches
     * meeting at each point depend on: constants that differ between the sides are selected by
     * those parameters there, e.g. {@code switch (jws) { case "RS256": return "SHA256withRSA"; ...
     * }}, while a check deciding only whether code runs selects nothing.
     */
    private static final class Selection {
        private final List<CodeElement> elements;
        private final Map<Label, Integer> labels;
        /** Branch -> the parameters its condition depends on, as interpreted so far. */
        private Map<Integer, Long> branches;
        /**
         * Computed when values with different constants first meet, which is rare: until then, no
         * meeting point matters.
         */
        private int[] ipdom;
        /** Meeting point, {@code elements.size()} for the exit -> the parameters of its branches. */
        private Map<Integer, Long> meeting;
        private State[] states;
        private boolean returnsSeen;
        private boolean grewLate;
        /** Whether different constants met before any branch on parameters was seen, e.g. in a loop. */
        private boolean metBeforeBranches;

        Selection(List<CodeElement> elements, Map<Label, Integer> labels) {
            this.elements = elements;
            this.labels = labels;
        }

        /** Starts a pass over the method. */
        void start(State[] states) {
            this.states = states;
            returnsSeen = false;
        }

        /** Records a branch's condition: the parameters it depends on, merged where its sides meet. */
        void branch(int index, long dependsOn) {
            if (dependsOn == 0) {
                return;
            }
            if (branches == null) {
                branches = new HashMap<>();
            }
            final long prev = branches.getOrDefault(index, 0L);
            if ((prev | dependsOn) != prev) {
                branches.put(index, prev | dependsOn);
                if (ipdom != null) {
                    meetAt(index, dependsOn);
                }
            }
        }

        private void meetAt(int branch, long dependsOn) {
            final int join = ipdom[branch];
            if (join == PostDominators.NONE) {
                return;
            }
            final long prev = meeting.getOrDefault(join, 0L);
            if ((prev | dependsOn) != prev) {
                meeting.put(join, prev | dependsOn);
                // values met there before without it
                grewLate |= join == elements.size() ? returnsSeen : states[join] != null;
            }
        }

        /** The parameters of the branches meeting at an element. */
        long at(int index) {
            if (branches == null) {
                return 0;
            }
            if (ipdom == null) {
                ipdom = PostDominators.immediate(elements, labels);
                meeting = new HashMap<>();
                branches.forEach(this::meetAt);
                // only merges of different constants miss a selection
                grewLate = metBeforeBranches && grewLate;
            }
            return meeting.getOrDefault(index, 0L);
        }

        boolean takeGrewLate() {
            final boolean g = grewLate;
            grewLate = false;
            return g;
        }

        /**
         * Merges a value arriving where paths meet: constants differing from those met before are
         * selected by the parameters of the branches whose sides meet there.
         *
         * @param met what met there so far
         * @param arriving the value arriving
         * @param at the meeting element, {@code elements.size()} for the exit
         * @return the merged value
         */
        AVal meet(AVal met, AVal arriving, int at) {
            final AVal merged = met.merge(arriving);
            if (met.consts().isEmpty() || arriving.consts().isEmpty() || met.consts().equals(arriving.consts())) {
                return merged;
            }
            if (branches == null) {
                metBeforeBranches = true;
                return merged;
            }
            if (at == elements.size()) {
                returnsSeen = true;
            }
            return merged.selectedBy(at(at));
        }

        /** Merges a returned value: returns on the sides of branches on parameters meet at the exit. */
        AVal returned(AVal met, AVal arriving) {
            final AVal merged = meet(met, arriving, elements.size());
            returnsSeen = true;
            return merged;
        }
    }

    /** The instruction before an element, skipping labels and line numbers; {@code null} if none. */
    private static CodeElement previousInstruction(List<CodeElement> elements, int i) {
        final int j = previousInstructionIndex(elements, i);
        return j < 0 ? null : elements.get(j);
    }

    /**
     * Folds {@code X.class.getName()} and {@code getSimpleName()}: the call right after the class
     * literal is loaded, as in {@code PREFIX = Blowfish.class.getName()}. The class literal itself
     * stays an unknown value, so only the name becomes a constant.
     *
     * @return the name, or {@code null} if the call isn't one of these on a class literal
     */
    private static String className(CodeElement previous, InvokeInstruction ii) {
        if (!(previous instanceof ConstantInstruction ci) || !(ci.constantValue() instanceof ClassDesc cd) || cd.isArray()
                || cd.isPrimitive() || ii.opcode() != Opcode.INVOKEVIRTUAL
                || !ii.owner().asInternalName().equals("java/lang/Class")
                || !ii.type().stringValue().equals("()Ljava/lang/String;")) {
            return null;
        }
        final String desc = cd.descriptorString();
        final String binary = desc.substring(1, desc.length() - 1).replace('/', '.');
        return switch (ii.name().stringValue()) {
            case "getName" -> binary;
            case "getSimpleName" -> {
                final String simple = binary.substring(Math.max(binary.lastIndexOf('.'), binary.lastIndexOf('$')) + 1);
                yield simple.isEmpty() || Character.isDigit(simple.charAt(0)) ? null : simple;
            }
            default -> null;
        };
    }

    private static AVal constant(ConstantInstruction ci) {
        if (ci.opcode() == Opcode.ACONST_NULL) {
            return AVal.UNKNOWN;
        }
        final Object v = ci.constantValue();
        if (v instanceof String || v instanceof Integer || v instanceof Long || v instanceof Float || v instanceof Double) {
            return AVal.constant(v);
        }
        return AVal.UNKNOWN;
    }

    private static void operator(State s, OperatorInstruction oi, String method, int line) {
        final List<AVal> operands = new ArrayList<>(2);
        operands.add(s.pop());
        switch (oi.opcode()) {
            case INEG, LNEG, FNEG, DNEG, ARRAYLENGTH -> {
            }
            default -> operands.add(s.pop());
        }
        // computed from its operands: their parameters select it, their causes are its own
        final AVal result = AVal.computed(operands,
                AVal.Unknown.of(AVal.Cause.COMPUTED, oi.opcode().name().toLowerCase(Locale.ROOT), method, line));
        switch (oi.opcode()) {
            case LCMP, FCMPL, FCMPG, DCMPL, DCMPG, ARRAYLENGTH -> s.push(result);
            default -> s.push(result, oi.typeKind().slotSize());
        }
    }

    /**
     * Whether a static field this artifact doesn't have stands for itself, as a constant named by
     * its owner and name: a library's, or an object of another analyzed artifact, e.g. an enum
     * constant, which its name identifies there. A string or a primitive of another analyzed
     * artifact is set in code (javac inlines constants), and its name says nothing of its value.
     */
    private boolean namedByField(FieldInstruction fi) {
        final String owner = fi.owner().asInternalName();
        if (analyzedClasses.contains(owner)) {
            return false;
        }
        final ClassDesc type = fi.typeSymbol();
        final boolean text = type.isPrimitive() || type.descriptorString().equals("Ljava/lang/String;");
        return !text || !externalReturns.inOtherArtifact(owner);
    }

    private void field(State s, FieldInstruction fi, String method, int index, int line) {
        final String key = fi.owner().asInternalName() + "." + fi.name().stringValue();
        final int size = TypeKind.from(fi.typeSymbol()).slotSize();
        switch (fi.opcode()) {
            case GETSTATIC -> {
                final AVal v = fieldValue(key);
                if (specializing > 0 && fi.name().stringValue().startsWith("$SwitchMap$")
                        && fi.typeSymbol().descriptorString().equals("[I")) {
                    s.push(AVal.constant(new SwitchMap(fi.owner().asInternalName(), fi.name().stringValue())));
                } else if (specializing > 0 && enumConstantFields.contains(key)) {
                    // the enum constant, named by its field, as a library's is, and its object
                    s.push(enumConstant(new StaticField(fi.owner().asInternalName(), fi.name().stringValue())), size);
                } else if (v != null) {
                    s.push(v, size);
                } else if (namedByField(fi)) {
                    // a library constant without a known value, e.g. MLKEMParameters.ml_kem_1024:
                    // sonar-cryptography's mappers recognize such constants by their name, which
                    // is its text; names tables can name it by owner, e.g. FipsAES.KW
                    s.push(AVal.constant(new StaticField(fi.owner().asInternalName(), fi.name().stringValue())), size);
                } else {
                    s.push(AVal.unknown(AVal.Unknown.of(AVal.Cause.FIELD, key, method, line)), size);
                }
            }
            case GETFIELD -> {
                final AVal receiver = s.pop();
                final AVal field = fieldValue(key);
                final AVal unknown = AVal.unknown(AVal.Unknown.of(AVal.Cause.FIELD, key, method, line));
                final AVal read = heap.read(field == null ? unknown : field, receiver, method, method + "#" + index, unknown);
                s.push(specializing > 0 ? bindStored(read) : read, size);
            }
            case PUTSTATIC -> {
                final AVal v = s.pop();
                s.left = heap.leave(v, privateArrayFields.contains(key), s.left);
                putField(key, v, method);
            }
            default -> {
                final AVal v = s.pop();
                s.left = heap.leave(v, privateArrayFields.contains(key), s.left);
                putField(key, v, method);
                s.pop();
            }
        }
    }

    /**
     * Reads a registry: a map held in a static field, and the fields of the objects stored in it,
     * by key. Interprets the methods putting into the map and those storing into the fields, and
     * reads each object's fields through the calls that created it, e.g. xmlsec's {@code new
     * Algorithm("AES", "AES/CBC/ISO10126Padding", 128)} under {@code XMLCipher.AES_128}.
     *
     * @param mapField the map's field, {@code internal/Owner.field}
     * @param valueFields the fields of the stored objects, {@code internal/Owner.field}
     * @return key -> field -> the constants the objects stored under the key hold in it, keys in
     *         their string order; empty if the map has no entry with a constant key
     */
    public Map<Object, Map<String, Set<Object>>> readRegistry(String mapField, List<String> valueFields) {
        final Set<String> roots = new HashSet<>(mapPutters.getOrDefault(mapField, List.of()));
        roots.addAll(fieldWriters.getOrDefault(mapField, List.of()));
        for (String f : valueFields) {
            roots.addAll(fieldWriters.getOrDefault(f, List.of()));
            // and the constructors delegating to those writers, e.g. this(requiredKey, jceName, 0)
            final String owner = f.substring(0, f.lastIndexOf('.'));
            for (ClassModel cm : classes) {
                if (cm.thisClass().asInternalName().equals(owner)) {
                    for (MethodModel mm : cm.methods()) {
                        if (mm.methodName().stringValue().equals("<init>")) {
                            roots.add(owner + ".<init>" + mm.methodType().stringValue());
                        }
                    }
                }
            }
        }
        final List<MethodResult> results = analyze(closure(roots));
        final ObjectCalls calls = new ObjectCalls(results);
        final Map<Object, Map<String, Set<Object>>> registry = new TreeMap<>(Comparator.comparing(String::valueOf));
        final AVal map = fields.get(mapField);
        if (map == null) {
            return registry;
        }
        for (int m : heap.allocationsOf(map)) {
            for (Map.Entry<Object, AVal> e : heap.entries(m).entrySet()) {
                final List<Integer> stored = heap.allocationsOf(e.getValue());
                final Map<String, Set<Object>> row = registry.computeIfAbsent(e.getKey(), k -> new TreeMap<>());
                for (String field : valueFields) {
                    final Set<Object> consts = row.computeIfAbsent(field,
                            k -> new TreeSet<>(Comparator.comparing(String::valueOf)));
                    final AVal value = fields.getOrDefault(field, AVal.UNKNOWN);
                    for (AVal.StoredParam p : value.stored()) {
                        for (int o : stored) {
                            final List<Callers.Hit> hits = new ArrayList<>();
                            calls.expand(new AVal.StoredParam(p.method(), p.index(), List.of(new AVal.Alloc(o))), null, "",
                                    new HashSet<>(), hits,
                                    new LinkedHashSet<>());
                            hits.forEach(h -> consts.add(h.value()));
                        }
                    }
                }
            }
        }
        return registry;
    }

    /**
     * A field read on the receiver of a method, as one of this analysis's calls to the method sees
     * it: tagged with the call's receiver objects, the receiver of the calling method again, any
     * object's if they aren't known, or nothing for objects only opaque calls return.
     *
     * @param stored the stored parameter, tagged with the receiver
     * @param call the call to the method
     * @param caller the calling method
     * @return the stored parameters, in the caller's terms
     */
    public synchronized Set<AVal.StoredParam> onReceiver(AVal.StoredParam stored, CallSite call, String caller) {
        final AVal v = new AVal(Set.of(), AVal.Completeness.EXACT, 0, Set.of(stored), Set.of());
        return heap.onCall(v, call.receiver(), call.args(), call.signature(), caller, caller + "#" + call.id()).stored();
    }

    /**
     * The field reads on objects of unknown origin, which give nothing: {@code method#index}.
     *
     * @return the reads, in no particular order
     */
    public Set<String> unknownOriginReads() {
        return heap.unknownOriginReads();
    }

    /**
     * Merges a stored value into a field's. The storing method's parameters become {@link
     * AVal.StoredParam}s: a method reading the field has parameters of its own.
     */
    private void putField(String key, AVal stored, String method) {
        if (specializing > 0) {
            // what holds only for some constants isn't a field's value
            return;
        }
        if (enumConstantFields.contains(key) && method.equals(key.substring(0, key.indexOf('.')) + ".<clinit>()V")) {
            final StaticField constant = new StaticField(key.substring(0, key.indexOf('.')),
                    key.substring(key.indexOf('.') + 1));
            for (AVal.Ref o : stored.objects()) {
                if (o instanceof AVal.Alloc a) {
                    enumObjects.put(a.site(), constant);
                }
            }
        }
        final AVal v = asStored(stored, method);
        final AVal prev = fields.get(key);
        final AVal merged = prev == null ? v : prev.merge(v);
        if (prev == null || merged != prev) {
            fields.put(key, merged);
            changed(key(FIELD, key));
        }
    }

    private static boolean onlyCreated(AVal v) {
        for (AVal.Ref r : v.objects()) {
            if (!(r instanceof AVal.Created)) {
                return false;
            }
        }
        return true;
    }

    /** An array created at a site, an object whose elements the heap keeps. */
    private AVal newArray(String method, int index, int line, String type, int dimensions) {
        final int id = siteId(method, index);
        heap.arrayAllocation(id, type, dimensions, method);
        return AVal.allocated(id, AVal.Unknown.of(AVal.Cause.OBJECT, "new " + type, method, line));
    }

    /**
     * What an array passed to a call is as an argument: its elements' value, as for an API taking
     * protocol names in a {@code String[]}; a parameter passed on stays the parameter, whose callers
     * pass the elements in turn. The array's own objects aren't kept.
     */
    private AVal passedArray(AVal arg, String method, int line, Set<Integer> left) {
        final AVal.Unknown element = AVal.Unknown.of(AVal.Cause.ARRAY, "element", method, line);
        AVal v = arg.hasCreated() ? heap.element(arg.createdObjects(), method, left, element) : AVal.NONE;
        if (arg.params() != 0 || !arg.stored().isEmpty() || !arg.consts().isEmpty()) {
            v = v.merge(new AVal(arg.consts(), arg.completeness(), arg.params(), arg.stored(), Set.of(), arg.selectors(),
                    arg.causes()));
        } else if (!arg.hasCreated()) {
            v = AVal.unknown(List.of(arg), element);
        }
        return v.objects().isEmpty() ? v
                : new AVal(v.consts(), v.completeness(), v.params(), v.stored(), Set.of(), v.selectors(), v.causes());
    }

    /**
     * A value as stored into the heap, where methods other than the storing one read it: the
     * storing method's parameters become its stored parameters, and the storing method's receiver
     * isn't kept, only objects created at sites.
     */
    private static AVal asStored(AVal stored, String method) {
        if (stored.params() == 0 && stored.stored().isEmpty() && onlyCreated(stored)) {
            return stored;
        }
        final Set<AVal.StoredParam> params = new HashSet<>();
        for (int p = 0; p < AVal.MAX_PARAMS; p++) {
            if ((stored.params() & (1L << p)) != 0) {
                params.add(new AVal.StoredParam(method, p));
            }
        }
        // a field read on this, stored elsewhere: its receiver is no longer this method's
        final Set<AVal.StoredParam> kept = new HashSet<>();
        for (AVal.StoredParam p : stored.stored()) {
            kept.add(Heap.detached(p));
        }
        final Set<AVal.StoredParam> all = AVal.union(AVal.ordered(kept), params);
        // the storing method's receiver isn't the reader's: only objects created at sites
        final boolean dropped = all.size() < kept.size() + params.size();
        return new AVal(stored.consts(), dropped ? stored.completeness().max(AVal.Completeness.OPEN) : stored.completeness(),
                0, all, stored.createdObjects().objects(), 0,
                dropped ? AVal.causes(stored.causes(), Set.of(AVal.TOO_MANY_STORED)) : stored.causes());
    }

    /** Records what a method returns: its constants and parameters, not its own objects. */
    private void putReturn(String method, AVal returned) {
        heap.returned(method, returned);
        final AVal v = new AVal(returned.consts(), returned.completeness(), returned.params(), returned.stored(), Set.of(),
                returned.selectors(), returned.causes());
        final AVal prev = returns.get(method);
        final AVal merged = prev == null ? v : prev.merge(v);
        if (prev == null || merged != prev) {
            returns.put(method, merged);
            changed(key(RETURN, method));
        }
    }

    /**
     * What a call returns, as far as known from the method it runs: its constants, and the
     * arguments it returns unchanged, with their constants and the caller's parameters.
     */
    private AVal returnedBy(String key, AVal[] args, AVal receiver, String method, String at, int line) {
        final AVal returned = returnOf(key);
        if (returned == null) {
            // not interpreted (yet): what it returns isn't known
            return AVal.unknown(AVal.Unknown.of(AVal.Cause.LIMIT, "summary " + key, method, line));
        }
        return heap.onCall(returned, receiver, args, key, method, at).inCaller(args);
    }

    /**
     * The method a virtual call runs where all its receiver's objects are of known classes, which
     * resolve it to the same analyzed implementation, e.g. a getter of a class that isn't final.
     *
     * @return the method, {@code owner.name+descriptor}, or {@code null} if it isn't known
     */
    private String dispatch(InvokeInstruction ii, AVal receiver) {
        if (ii.opcode() != Opcode.INVOKEVIRTUAL && ii.opcode() != Opcode.INVOKEINTERFACE) {
            return null;
        }
        final Set<String> types = heap.allocatedTypes(receiver);
        if (types == null) {
            return null;
        }
        final String member = ii.name().stringValue() + ii.type().stringValue();
        String target = null;
        for (String type : types) {
            final String m = implementation(type, member);
            if (m == null || (target != null && !target.equals(m))) {
                return null;
            }
            target = m;
        }
        return target != null && (dispatchable.contains(target) || exactMethods.contains(target)) ? target : null;
    }

    /** The implementation of a method a class runs: its own or a superclass's, among the analyzed classes. */
    private String implementation(String type, String member) {
        for (String t = type; t != null;) {
            final ClassModel cm = classModels.get(t);
            if (cm == null) {
                return null;
            }
            for (MethodModel mm : cm.methods()) {
                if ((mm.methodName().stringValue() + mm.methodType().stringValue()).equals(member)) {
                    return mm.flags().has(AccessFlag.ABSTRACT) ? null : t + "." + member;
                }
            }
            t = cm.superclass().map(ClassEntry::asInternalName).orElse(null);
        }
        return null;
    }

    /**
     * The methods a virtual call to a method returning a {@code String} or an {@code int} may run
     * among the analyzed classes: the implementation each class may run, for the class the call
     * names and the classes extending or implementing it. Classes outside the analyzed ones aren't
     * assumed, as callers outside them aren't.
     *
     * @param callee the method as referenced, {@code owner.name+descriptor}
     * @return the methods, or {@code null} if the class referenced isn't analyzed, the method
     *         returns another type, or no analyzed class implements it
     */
    private Overrides overrides(String callee) {
        if (!callee.endsWith(")Ljava/lang/String;") && !callee.endsWith(")I")) {
            return null;
        }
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
                    // one that reads fields or calls methods, whose interpretation would bring in
                    // theirs, a superclass outside the analyzed classes, or an interface's default method
                    complete = false;
                }
            }
            result = methods.isEmpty() ? null : new Overrides(List.copyOf(methods), complete);
        }
        overrides.put(callee, result);
        return result;
    }

    /** The analyzed classes extending or implementing each class directly. */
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

    /**
     * What a virtual call may run, where no one method is known: the implementations of the
     * classes its receiver's objects are, if all are known, otherwise the analyzed overrides.
     *
     * @return the methods, or {@code null} if none is known to run
     */
    private Overrides union(InvokeInstruction ii, AVal receiver, String callee) {
        if (ii.opcode() != Opcode.INVOKEVIRTUAL && ii.opcode() != Opcode.INVOKEINTERFACE) {
            return null;
        }
        final Overrides all = overrides(callee);
        if (all == null) {
            return null;
        }
        final Set<String> types = heap.allocatedTypes(receiver);
        if (types == null) {
            return all;
        }
        final String member = callee.substring(callee.lastIndexOf('.', callee.indexOf('(')) + 1);
        final Set<String> methods = new TreeSet<>();
        boolean complete = true;
        for (String type : types) {
            final String m = implementation(type, member);
            if (m != null && leaves.contains(m)) {
                methods.add(m);
            } else {
                complete = false;
            }
        }
        // the receiver's classes run none of the overrides merged: not the others' either
        return methods.isEmpty() ? null : new Overrides(List.copyOf(methods), complete);
    }

    private void invoke(State s, InvokeInstruction ii, String method, String source, int index, int line,
            Map<Integer, CallSite> calls, Map<Integer, Integer> newSites) {
        final MethodTypeDesc t = ii.typeSymbol();
        final AVal[] args = new AVal[t.parameterCount()];
        for (int p = args.length - 1; p >= 0; p--) {
            args[p] = s.pop();
        }
        final boolean isStatic = ii.opcode() == Opcode.INVOKESTATIC;
        final AVal receiver = isStatic ? AVal.UNKNOWN : s.pop();
        final String name = ii.name().stringValue();

        final int id = siteId(method, index);
        final CallSite cs = calls.computeIfAbsent(index, k -> {
            final CallSite c = new CallSite(id, method, source, ii.owner().asInternalName(), name, ii.type().stringValue(),
                    isStatic, line, args.length);
            c.index = index;
            // merged into on every path reaching the call, from nothing yet
            Arrays.fill(c.args, AVal.NONE);
            if (!isStatic) {
                c.receiver = AVal.NONE;
            }
            return c;
        });
        cs.receiver = cs.receiver.merge(receiver);
        for (int p = 0; p < args.length; p++) {
            cs.args[p] = cs.args[p].merge(t.parameterType(p).isArray() ? passedArray(args[p], method, line, s.left) : args[p]);
        }
        for (AVal arg : args) {
            s.left = heap.leave(arg, false, s.left);
        }

        // every branch below sets what a call returning a value gives
        AVal result = AVal.NONE;
        if (name.equals("<init>")) {
            // the constructor creates the object allocated by the matching 'new'
            for (AVal.Ref o : receiver.objects()) {
                if (o instanceof AVal.Alloc a && newSites.containsKey(a.site())) {
                    cs.created = a.site();
                }
            }
        } else if (!t.returnType().descriptorString().equals("V")) {
            cs.created = id;
            final String callee = ii.owner().asInternalName() + "." + name + ii.type().stringValue();
            final MapContracts.Method contract = MAPS.match(ii.owner().asInternalName(), name, ii.type().stringValue());
            // a call runs one method exactly, or does by the class its receiver's objects are
            final String target = exactMethods.contains(callee) ? callee : dispatch(ii, receiver);
            // a method of another artifact the call runs exactly: what its summary there says
            final AVal.Passed external = target == null && !analyzedClasses.contains(ii.owner().asInternalName())
                    ? externalReturns.returned(callee)
                    : null;
            heap.callResult(id, target == null ? callee : target, target != null, cs.args);
            // a call to a method returning its receiver, as the class referenced implements it
            final String implemented = target != null ? target
                    : isStatic ? null : implementation(ii.owner().asInternalName(), name + ii.type().stringValue());
            if (implemented != null && returnsReceiverRead(implemented)) {
                heap.receiverResult(id, cs.receiver);
            }
            if (contract != null && contract.kind() == MapContracts.Kind.get && contract.key() < args.length) {
                heap.lookup(id, method, cs.receiver, cs.args[contract.key()]);
            } else if (contract != null && contract.value() != null && contract.value() < args.length) {
                heap.put(cs.receiver, cs.args[contract.key()], cs.args[contract.value()]);
            }
            AVal folded = stringResult(cs, receiver, args);
            if (folded == null && specializing > 0) {
                folded = constantTest(cs, receiver, args);
            }
            final Overrides union = folded == null && target == null && external == null ? union(ii, receiver, callee) : null;
            if (folded != null) {
                result = target == null ? folded
                        : folded.merge(returnedBy(target, args, receiver, method, method + "#" + index, line));
            } else if (target != null) {
                // what the method returns, as complete as its summary, and the object the call returns
                final AVal summary = returnOf(target);
                // specialized, constants passed for the parameters selecting what it returns evaluate it
                final AVal evaluated = specializing > 0 && summary != null && summary.selectors() != 0
                        ? evaluatedReturn(target, summary.selectors(), args)
                        : null;
                result = (evaluated == null ? returnedBy(target, args, receiver, method, method + "#" + index, line)
                        : heap.onCall(evaluated, receiver, args, target, method, method + "#" + index).inCaller(args))
                        .withObject(new AVal.Result(id));
                if (summary == null || summary.completeness() != AVal.Completeness.EXACT) {
                    result = result.selectedBy(argumentDependence(receiver, args));
                }
            } else if (external != null) {
                final AVal evaluated = specializing > 0 && external.selectors() != 0
                        ? evaluatedExternalReturn(callee, external.selectors(), args)
                        : null;
                result = (evaluated == null ? AVal.of(external) : evaluated).inCaller(args).withObject(new AVal.Result(id));
                if (external.completeness() != AVal.Completeness.EXACT) {
                    result = result.selectedBy(argumentDependence(receiver, args));
                }
            } else if (union != null) {
                // a call that can run several methods: what they return, merged, open if a class
                // may run something else
                AVal merged = union.complete() ? AVal.NONE
                        : AVal.unknown(AVal.Unknown.of(AVal.Cause.LIMIT, "overrides " + callee, method, line));
                boolean exact = union.complete();
                for (String m : union.methods()) {
                    final AVal summary = returnOf(m);
                    exact &= summary != null && summary.completeness() == AVal.Completeness.EXACT;
                    merged = merged.merge(returnedBy(m, args, receiver, method, method + "#" + index, line));
                }
                result = merged.withObject(new AVal.Result(id));
                if (!exact) {
                    result = result.selectedBy(argumentDependence(receiver, args));
                }
            } else {
                // computed from the receiver and the arguments, e.g. a condition alg.equals("RS256");
                // chosen outside what's analyzed, or by an operation on strings not folded
                result = AVal.result(id, opaqueCause(ii, contract, receiver, args, callee, method, line))
                        .selectedBy(argumentDependence(receiver, args));
            }
        }
        if (!t.returnType().descriptorString().equals("V")) {
            s.push(specializing > 0 ? bindStored(result) : result, TypeKind.from(t.returnType()).slotSize());
        }
    }

    /**
     * Why what a call into code that isn't followed returns isn't known: chosen there, a lookup by a
     * key that isn't constant, or, for an operation on strings that isn't folded, its operands'
     * causes, or the operation's own if they have none.
     */
    private static Set<AVal.Unknown> opaqueCause(InvokeInstruction ii, MapContracts.Method contract, AVal receiver, AVal[] args,
            String callee, String method, int line) {
        final String owner = ii.owner().asInternalName();
        final String detail = owner + "." + ii.name().stringValue();
        if (contract != null && contract.kind() == MapContracts.Kind.get) {
            return Set.of(AVal.Unknown.of(AVal.Cause.LOOKUP, detail, method, line));
        }
        if (owner.equals("java/lang/String") || owner.equals("java/lang/StringBuilder")
                || owner.equals("java/lang/StringBuffer")) {
            final List<AVal> operands = new ArrayList<>(args.length + 1);
            if (ii.opcode() != Opcode.INVOKESTATIC) {
                operands.add(receiver);
            }
            operands.addAll(Arrays.asList(args));
            return AVal.computed(operands, AVal.Unknown.of(AVal.Cause.COMPUTED, detail, method, line)).causes();
        }
        return Set.of(AVal.Unknown.of(AVal.Cause.CALL, detail, method, line));
    }

    /**
     * The constants a value is, if only those: its constants, or the enum constants its objects
     * are, named by their fields; {@code null} otherwise.
     *
     * @param v the value
     * @return the constants, or {@code null}
     */
    public Set<Object> constantsOf(AVal v) {
        final Set<Object> c = exactConsts(v);
        // an enum constant's field is final, set by the enum's initializer only: its object is
        // all it is, though a field's value is open
        if (c != null || v.params() != 0 || !v.stored().isEmpty() || !v.consts().isEmpty() || v.objects().isEmpty()) {
            return c;
        }
        final Set<Object> named = new HashSet<>();
        for (AVal.Ref o : v.objects()) {
            final StaticField f = o instanceof AVal.Alloc a ? enumObjects.get(a.site()) : null;
            if (f == null) {
                return null;
            }
            named.add(f);
        }
        return named;
    }

    /** What a parameter bound to a constant is: an enum constant also its object, as its field holds it. */
    private AVal boundValue(Object constant) {
        return constant instanceof StaticField f ? enumConstant(f) : AVal.constant(constant);
    }

    /**
     * An enum constant, named by its field, with the objects its field holds: exactly that, its
     * field being final and set by the enum's initializer only.
     */
    private AVal enumConstant(StaticField f) {
        final String key = f.owner() + "." + f.name();
        final AVal v = enumConstantFields.contains(key) ? fieldValue(key) : null;
        return new AVal(Set.of(f), AVal.Completeness.EXACT, 0, Set.of(), v == null ? Set.of() : v.objects(), 0);
    }

    /** An enum's constants' ordinals, read from its static initializer: {@code new E("NAME", ordinal, ...)}. */
    private Map<String, Integer> ordinals(String owner) {
        return ordinals.computeIfAbsent(owner, k -> {
            final Map<String, Integer> result = new HashMap<>();
            final List<CodeElement> code = staticInitializer(owner);
            String name = null;
            boolean afterNew = false;
            for (CodeElement el : code) {
                if (el instanceof NewObjectInstruction n) {
                    afterNew = n.className().asInternalName().equals(owner)
                            || subclassOf(n.className().asInternalName(), owner);
                    name = null;
                } else if (afterNew && el instanceof ConstantInstruction ci) {
                    if (name == null && ci.constantValue() instanceof String str) {
                        name = str;
                    } else if (name != null && ci.constantValue() instanceof Integer i) {
                        result.putIfAbsent(name, i);
                        afterNew = false;
                    }
                }
            }
            return result;
        });
    }

    /** Whether a class's superclass is another, e.g. an enum constant with a body. */
    private boolean subclassOf(String type, String superclass) {
        final ClassModel cm = classModels.get(type);
        return cm != null && cm.superclass().map(ClassEntry::asInternalName).orElse("").equals(superclass);
    }

    /** A class's static initializer's code, empty if it has none or isn't read. */
    private List<CodeElement> staticInitializer(String owner) {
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

    /**
     * The case an enum's {@code switch} looks up for a constant ordinal in its synthetic {@code
     * $SwitchMap$} array, read from the static initializer setting it: {@code
     * $SwitchMap$E[E.X.ordinal()] = case}. {@code null} if the top of the stack isn't such a lookup.
     */
    private AVal switchCase(State s) {
        final int n = s.stack.size();
        if (n < 2) {
            return null;
        }
        final Set<Object> array = exactConsts(s.stack.get(n - 2));
        final Integer ordinal = intConst(s.stack.get(n - 1));
        if (array == null || array.size() != 1 || !(array.iterator().next() instanceof SwitchMap map) || ordinal == null) {
            return null;
        }
        final Integer c = switchMaps.computeIfAbsent(map.owner() + "." + map.name(), k -> {
            final Map<Integer, Integer> cases = new HashMap<>();
            final List<CodeElement> code = staticInitializer(map.owner());
            for (int i = 0; i + 4 < code.size(); i++) {
                if (code.get(i) instanceof FieldInstruction m && m.opcode() == Opcode.GETSTATIC
                        && m.name().stringValue().equals(map.name())
                        && code.get(i + 1) instanceof FieldInstruction e && e.opcode() == Opcode.GETSTATIC
                        && code.get(i + 2) instanceof InvokeInstruction o && o.name().stringValue().equals("ordinal")
                        && code.get(i + 3) instanceof ConstantInstruction ci && ci.constantValue() instanceof Integer value
                        && code.get(i + 4) instanceof ArrayStoreInstruction) {
                    final Integer of = ordinals(e.owner().asInternalName()).get(e.name().stringValue());
                    if (of != null) {
                        cases.putIfAbsent(of, value);
                    }
                }
            }
            return cases;
        }).get(ordinal);
        // an ordinal the map doesn't list is the switch's default, 0
        return AVal.constant(c == null ? 0 : c);
    }

    /**
     * The call sites of a method interpreted with constants for some of its parameters, as if a
     * caller passed them: a condition on constants takes one side only ({@code String.equals},
     * {@code hashCode} and comparisons of {@code int}s folded, a {@code switch} on a constant goes
     * to its case), and an exact method called with constants for the parameters selecting what
     * it returns is interpreted with them the same way, in another artifact through {@link
     * ExternalReturns#evaluated}. Nothing found is kept: fields, the heap and summaries stay what
     * the analysis found, which the method's {@link #analyze} must have made.
     *
     * <p>
     * What isn't evaluated keeps its value over all paths: a condition on anything but a
     * constant {@code int} or {@code String}, e.g. an enum's {@code switch}, which is a lookup by
     * {@code ordinal()} in a synthetic array; a value computed by an operator; a method a virtual
     * call may dispatch to; a callee in a cycle of specializations.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @param bound per parameter index, the constant it's given, or {@code null} to leave it a
     *        parameter
     * @return its call sites, each with its {@link CallSite#index}, or {@code null} if it can't be
     *         interpreted
     */
    public List<CallSite> specializedCalls(String method, Object[] bound) {
        final Interpretation in = specialized(method, bound);
        return in == null ? null : in.calls();
    }

    /**
     * The call sites of a method interpreted as {@link #specializedCalls(String, Object[])} does,
     * the constants given to fields instead: those stored from the parameters of another method,
     * e.g. a constructor, wherever the method reads them, directly or as what a call returns.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @param bound per parameter index of {@code storedIn}, the constant it's given, or {@code null}
     * @param storedIn the method storing the fields from its parameters
     * @return its call sites, or {@code null} if it can't be interpreted
     */
    public List<CallSite> specializedCalls(String method, Object[] bound, String storedIn) {
        if (storedIn == null) {
            return specializedCalls(method, bound);
        }
        final String previousIn = this.storedIn;
        final Object[] previous = this.storedBound;
        this.storedIn = storedIn;
        this.storedBound = bound;
        try {
            final Interpretation in = specialized(method, null);
            return in == null ? null : in.calls();
        } finally {
            this.storedIn = previousIn;
            this.storedBound = previous;
        }
    }

    /** A value read from a field, or returned, with the stored parameters bound given their constants. */
    private AVal bindStored(AVal v) {
        if (storedIn == null || v.stored().isEmpty()) {
            return v;
        }
        Set<Object> consts = null;
        final List<AVal.StoredParam> rest = new ArrayList<>();
        for (AVal.StoredParam sp : v.stored()) {
            final Object c = sp.method().equals(storedIn) && sp.index() < storedBound.length ? storedBound[sp.index()] : null;
            if (c == null) {
                rest.add(sp);
            } else {
                if (consts == null) {
                    consts = new HashSet<>(v.consts());
                }
                consts.add(c);
            }
        }
        return consts == null ? v
                : new AVal(OrderedSet.copyOf(consts, AVal.ORDER), v.completeness(), v.params(), AVal.ordered(rest), v.objects(),
                        v.selectors(),
                        v.causes());
    }

    /**
     * What a method returns interpreted with constants for some of its parameters, as {@link
     * #specializedCalls} interprets it.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @param bound per parameter index, the constant it's given, or {@code null}
     * @return what it returns, or {@code null} if it can't be interpreted
     */
    public AVal.Passed specializedReturn(String method, Object[] bound) {
        final Interpretation in = specialized(method, bound);
        return in == null ? null : in.returned().passed();
    }

    private Interpretation specialized(String method, Object[] bound) {
        final String key = method + Arrays.toString(bound) + (storedIn == null ? "" : storedIn + Arrays.toString(storedBound));
        if (specialized.containsKey(key)) {
            return specialized.get(key);
        }
        if (!specializingNow.add(key)) {
            // a cycle: its value over all paths
            return null;
        }
        Interpretation in = null;
        final String owner = method.substring(0, method.indexOf('.'));
        final String member = method.substring(owner.length() + 1);
        final ClassModel cm = classModels.get(owner);
        if (cm != null) {
            for (MethodModel mm : cm.methods()) {
                if (mm.code().isPresent() && (mm.methodName().stringValue() + mm.methodType().stringValue()).equals(member)) {
                    specializing++;
                    heap.frozen++;
                    try {
                        in = interpret(method, sourceFile(cm, owner), mm, mm.code().get(), bound);
                    } catch (RuntimeException e) {
                        in = null;
                    } finally {
                        specializing--;
                        heap.frozen--;
                    }
                    break;
                }
            }
        }
        specializingNow.remove(key);
        specialized.put(key, in);
        return in;
    }

    /** What an exact method returns for the constants passed for the parameters selecting it, or {@code null}. */
    private AVal evaluatedReturn(String target, long selectors, AVal[] args) {
        final List<Object[]> combinations = combinations(args, selectors);
        if (combinations == null) {
            return null;
        }
        AVal result = AVal.NONE;
        for (Object[] bound : combinations) {
            final Interpretation in = specialized(target, bound);
            if (in == null) {
                return null;
            }
            result = result.merge(in.returned());
        }
        return result;
    }

    /** What a method of another artifact returns for the constants passed for the parameters selecting it, or {@code null}. */
    private AVal evaluatedExternalReturn(String callee, long selectors, AVal[] args) {
        final List<Object[]> combinations = combinations(args, selectors);
        if (combinations == null) {
            return null;
        }
        AVal result = AVal.NONE;
        for (Object[] bound : combinations) {
            final AVal.Passed p = externalReturns.evaluated(callee, bound);
            if (p == null) {
                return null;
            }
            result = result.merge(AVal.of(p));
        }
        return result;
    }

    /** Specializations evaluated for one call at most. */
    static final int MAX_COMBINATIONS = 16;

    /**
     * The constants arguments give the parameters of a mask, each combination once, as {@link
     * #specializedCalls} binds them; a parameter whose argument isn't only constants is left
     * unbound, e.g. a {@code null} passed. {@code null} if none is bound, or there are more than
     * {@link #MAX_COMBINATIONS}.
     *
     * @param args the arguments, by parameter index
     * @param mask the parameters to bind
     * @return the combinations, or {@code null}
     */
    public List<Object[]> combinations(AVal[] args, long mask) {
        List<Object[]> result = new ArrayList<>();
        result.add(new Object[args.length]);
        boolean any = false;
        for (int p = 0; p < args.length && p < AVal.MAX_PARAMS; p++) {
            if ((mask & (1L << p)) == 0) {
                continue;
            }
            final Set<Object> consts = constantsOf(args[p]);
            if (consts == null) {
                continue;
            }
            any = true;
            if (result.size() * consts.size() > MAX_COMBINATIONS) {
                return null;
            }
            final List<Object[]> next = new ArrayList<>(result.size() * consts.size());
            for (Object[] r : result) {
                for (Object c : consts) {
                    final Object[] b = r.clone();
                    b[p] = c;
                    next.add(b);
                }
            }
            result = next;
        }
        return any ? result : null;
    }

    /** A value's constants if it's only those, else {@code null}. */
    static Set<Object> exactConsts(AVal v) {
        return v.completeness() == AVal.Completeness.EXACT && v.params() == 0 && v.stored().isEmpty() && !v.consts().isEmpty()
                ? v.consts()
                : null;
    }

    /** A value's {@code int} if it's only that, else {@code null}. */
    private static Integer intConst(AVal v) {
        final Set<Object> c = exactConsts(v);
        return c != null && c.size() == 1 && c.iterator().next() instanceof Integer i ? i : null;
    }

    /** Whether a conditional branch is taken, decided by constants on the stack, or {@code null}. */
    private static Boolean decided(Opcode op, State s) {
        final int n = s.stack.size();
        switch (op) {
            case IFEQ, IFNE, IFLT, IFGE, IFGT, IFLE -> {
                final Integer v = n < 1 ? null : intConst(s.stack.get(n - 1));
                if (v == null) {
                    return null;
                }
                return switch (op) {
                    case IFEQ -> v == 0;
                    case IFNE -> v != 0;
                    case IFLT -> v < 0;
                    case IFGE -> v >= 0;
                    case IFGT -> v > 0;
                    default -> v <= 0;
                };
            }
            case IF_ICMPEQ, IF_ICMPNE, IF_ICMPLT, IF_ICMPGE, IF_ICMPGT, IF_ICMPLE -> {
                final Integer a = n < 2 ? null : intConst(s.stack.get(n - 2));
                final Integer b = n < 2 ? null : intConst(s.stack.get(n - 1));
                if (a == null || b == null) {
                    return null;
                }
                return switch (op) {
                    case IF_ICMPEQ -> a.intValue() == b.intValue();
                    case IF_ICMPNE -> a.intValue() != b.intValue();
                    case IF_ICMPLT -> a < b;
                    case IF_ICMPGE -> a >= b;
                    case IF_ICMPGT -> a > b;
                    default -> a <= b;
                };
            }
            case IF_ACMPEQ, IF_ACMPNE -> {
                // e.g. alg == Algorithm.HS256, enum constants named by their fields
                final Set<Object> a = n < 2 ? null : exactConsts(s.stack.get(n - 2));
                final Set<Object> b = n < 2 ? null : exactConsts(s.stack.get(n - 1));
                if (a == null || b == null || a.size() != 1 || b.size() != 1) {
                    return null;
                }
                return a.equals(b) == (op == Opcode.IF_ACMPEQ);
            }
            case IFNULL, IFNONNULL -> {
                // a constant isn't null; a value that may be null isn't only constants
                return n < 1 || exactConsts(s.stack.get(n - 1)) == null ? null : op == Opcode.IFNONNULL;
            }
            default -> {
                return null;
            }
        }
    }

    /** A {@code switch}: to every case, or, specialized on a constant key, to its case only. */
    private void switchOn(State s, int i, Label defaultTarget, List<SwitchCase> cases, Selection sel, State[] states,
            Deque<Integer> work, Map<Label, Integer> labels) {
        final Integer key = specializing > 0 && !s.stack.isEmpty() ? intConst(s.stack.get(s.stack.size() - 1)) : null;
        sel.branch(i, s.pop().dependsOn());
        if (key != null) {
            Label target = defaultTarget;
            for (SwitchCase c : cases) {
                if (c.caseValue() == key) {
                    target = c.target();
                    break;
                }
            }
            flow(sel, states, work, labels.get(target), s);
            return;
        }
        flow(sel, states, work, labels.get(defaultTarget), s);
        for (SwitchCase c : cases) {
            flow(sel, states, work, labels.get(c.target()), s);
        }
    }

    /**
     * Folds a test on a constant {@code String} or enum constant, for an interpretation
     * specialized on constants, or {@code null}.
     */
    private AVal constantTest(CallSite cs, AVal receiver, AVal[] args) {
        if (!cs.isStatic && receiver != null) {
            final Set<Object> e = exactConsts(receiver);
            if (e != null && e.size() == 1 && e.iterator().next() instanceof StaticField f && args.length == 0) {
                if (cs.name.equals("ordinal") && cs.descriptor.equals("()I")) {
                    final Integer ordinal = ordinals(f.owner()).get(f.name());
                    return ordinal == null ? null : AVal.constant(ordinal);
                }
                if (cs.name.equals("name") && cs.descriptor.equals("()Ljava/lang/String;")
                        && enumConstantFields.contains(f.owner() + "." + f.name())) {
                    return AVal.constant(f.name());
                }
            }
        }
        if (!cs.owner.equals("java/lang/String")) {
            return null;
        }
        final Set<Object> r = exactConsts(receiver);
        if (r == null || r.size() != 1 || !(r.iterator().next() instanceof String str)) {
            return null;
        }
        final Set<Object> a = args.length == 1 ? exactConsts(args[0]) : null;
        final Object arg = a != null && a.size() == 1 ? a.iterator().next() : null;
        return switch (cs.name) {
            case "hashCode" -> args.length == 0 ? AVal.constant(str.hashCode()) : null;
            case "isEmpty" -> args.length == 0 ? AVal.constant(str.isEmpty() ? 1 : 0) : null;
            case "equals" -> arg != null ? AVal.constant(str.equals(arg) ? 1 : 0) : null;
            case "equalsIgnoreCase" -> arg instanceof String o ? AVal.constant(str.equalsIgnoreCase(o) ? 1 : 0) : null;
            default -> null;
        };
    }

    /**
     * The parameters a call's receiver and arguments depend on: what a result the callee's summary
     * doesn't know, e.g. an object it computes, or that of an opaque call, may be computed from.
     */
    private static long argumentDependence(AVal receiver, AVal[] args) {
        long from = receiver.dependsOn();
        for (AVal a : args) {
            from |= a.dependsOn();
        }
        return from;
    }

    /**
     * Folds a few common {@code String} methods on constant receivers, e.g. {@code
     * "AES".toUpperCase()}.
     *
     * @return the constant, or {@code null} if the call isn't folded
     */
    private static AVal stringResult(CallSite cs, AVal receiver, AVal[] args) {
        final String str = cs.owner.equals("java/lang/String") ? AVal.text(receiver.single()) : null;
        if (str != null) {
            switch (cs.name) {
                case "toUpperCase", "toLowerCase", "trim", "intern", "toString" -> {
                    if (args.length == 0 || cs.name.startsWith("to") && args.length == 1) {
                        final String v = switch (cs.name) {
                            case "toUpperCase" -> str.toUpperCase(Locale.ROOT);
                            case "toLowerCase" -> str.toLowerCase(Locale.ROOT);
                            case "trim" -> str.trim();
                            default -> str;
                        };
                        return AVal.constant(v);
                    }
                }
                default -> {
                }
            }
        }
        if (cs.owner.equals("java/lang/String") && cs.name.equals("valueOf") && args.length == 1 && args[0].single() != null) {
            return AVal.constant(String.valueOf(args[0].single()));
        }
        return null;
    }

    /**
     * An {@code invokedynamic}. String concatenation compiled to {@code makeConcatWithConstants}
     * is folded when all arguments are constants. A method reference is recorded as a call site
     * of the referenced method, see {@link #methodReference}.
     */
    private void invokeDynamic(State s, InvokeDynamicInstruction id, String method, String source, int index, int line,
            Map<Integer, CallSite> calls) {
        methodReference(id, method, source, index, line, calls);
        final MethodTypeDesc t = id.typeSymbol();
        final AVal[] args = new AVal[t.parameterCount()];
        for (int p = args.length - 1; p >= 0; p--) {
            args[p] = s.pop();
            // captured by a lambda, or passed to a bootstrap's target
            s.left = heap.leave(args[p], false, s.left);
        }
        if (t.returnType().descriptorString().equals("V")) {
            return;
        }
        // an object the instruction creates, e.g. a lambda, unless it concatenates
        AVal result = AVal
                .unknown(AVal.Unknown.of(AVal.Cause.OBJECT, "invokedynamic " + id.name().stringValue(), method, line));
        if (id.bootstrapMethod().methodName().equals("makeConcatWithConstants")
                && !id.bootstrapArgs().isEmpty()
                && id.bootstrapArgs().get(0) instanceof String recipe) {
            final StringBuilder sb = new StringBuilder();
            int arg = 0;
            int constant = 1;
            boolean ok = true;
            for (char ch : recipe.toCharArray()) {
                if (ch == '\u0001') {
                    final Object v = arg < args.length ? args[arg++].single() : null;
                    if (v == null) {
                        ok = false;
                        break;
                    }
                    sb.append(v);
                } else if (ch == '\u0002') {
                    sb.append(id.bootstrapArgs().get(constant++));
                } else {
                    sb.append(ch);
                }
            }
            result = ok ? AVal.constant(sb.toString())
                    : AVal.computed(Arrays.asList(args), AVal.Unknown.of(AVal.Cause.COMPUTED, "concatenation", method, line));
        }
        s.push(result, TypeKind.from(t.returnType()).slotSize());
    }

    /**
     * Records a method reference ({@code SHA256Digest::new}) as a call site of the referenced
     * method, with unknown receiver and arguments: what it is called with isn't known where the
     * reference is created. A lambda isn't one: its body is a method of this class, with call
     * sites of its own.
     */
    private void methodReference(InvokeDynamicInstruction id, String method, String source, int index, int line,
            Map<Integer, CallSite> calls) {
        final CallSite cs = methodReference(id, method, source, siteId(method, index), line);
        if (cs != null) {
            calls.putIfAbsent(index, cs);
        }
    }

    /**
     * The call site a method reference stands for, or {@code null} if the instruction isn't a
     * method reference to record.
     *
     * @param id the instruction
     * @param method the method containing it
     * @param source the method's source file
     * @param site the id the call site gets
     * @param line the instruction's line
     * @return the call site, with unknown receiver and arguments
     */
    private static CallSite methodReference(InvokeDynamicInstruction id, String method, String source, int site, int line) {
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
        if (target.methodName().startsWith("lambda$") && owner.equals(method.substring(0, method.indexOf('.')))) {
            return null;
        }
        final boolean constructor = target.kind() == DirectMethodHandleDesc.Kind.CONSTRUCTOR;
        final String descriptor = target.lookupDescriptor();
        final CallSite cs = new CallSite(site, method, source, owner, constructor ? "<init>" : target.methodName(), descriptor,
                isStatic, line, MethodTypeDesc.ofDescriptor(descriptor).parameterCount());
        // passed by whatever calls the functional interface's method
        final AVal passed = AVal.unknown(AVal.Unknown.of(AVal.Cause.CALL,
                id.typeSymbol().returnType().descriptorString().replaceAll("^L|;$", "") + "." + id.name().stringValue(), method,
                line));
        Arrays.fill(cs.args, passed);
        if (!isStatic) {
            cs.receiver = passed;
        }
        if (constructor || !descriptor.endsWith(")V")) {
            cs.created = site;
        }
        return cs;
    }

    /** An entry of the operand stack: a value and whether it takes two slots. */
    private record Entry(AVal value, boolean wide) {
        static Entry pop(State s) {
            final boolean w = s.topWide();
            return new Entry(s.pop(), w);
        }

        void push(State s) {
            s.push(value, wide);
        }
    }

    /** The instructions moving stack slots, by the JVM's rules for values taking one or two slots. */
    private static void stack(State s, Opcode op) {
        switch (op) {
            case POP -> s.pop();
            case POP2 -> {
                if (!Entry.pop(s).wide()) {
                    s.pop();
                }
            }
            case DUP -> {
                final Entry v = Entry.pop(s);
                v.push(s);
                v.push(s);
            }
            case DUP_X1 -> {
                final Entry v1 = Entry.pop(s), v2 = Entry.pop(s);
                v1.push(s);
                v2.push(s);
                v1.push(s);
            }
            case DUP_X2 -> {
                final Entry v1 = Entry.pop(s), v2 = Entry.pop(s);
                if (v2.wide()) {
                    v1.push(s);
                    v2.push(s);
                    v1.push(s);
                } else {
                    final Entry v3 = Entry.pop(s);
                    v1.push(s);
                    v3.push(s);
                    v2.push(s);
                    v1.push(s);
                }
            }
            case DUP2 -> {
                final Entry v1 = Entry.pop(s);
                if (v1.wide()) {
                    v1.push(s);
                    v1.push(s);
                } else {
                    final Entry v2 = Entry.pop(s);
                    v2.push(s);
                    v1.push(s);
                    v2.push(s);
                    v1.push(s);
                }
            }
            case DUP2_X1 -> {
                final Entry v1 = Entry.pop(s);
                if (v1.wide()) {
                    final Entry v2 = Entry.pop(s);
                    v1.push(s);
                    v2.push(s);
                    v1.push(s);
                } else {
                    final Entry v2 = Entry.pop(s), v3 = Entry.pop(s);
                    v2.push(s);
                    v1.push(s);
                    v3.push(s);
                    v2.push(s);
                    v1.push(s);
                }
            }
            case DUP2_X2 -> {
                final Entry v1 = Entry.pop(s);
                if (v1.wide()) {
                    final Entry v2 = Entry.pop(s);
                    if (v2.wide()) {
                        v1.push(s);
                        v2.push(s);
                        v1.push(s);
                    } else {
                        final Entry v3 = Entry.pop(s);
                        v1.push(s);
                        v3.push(s);
                        v2.push(s);
                        v1.push(s);
                    }
                } else {
                    final Entry v2 = Entry.pop(s), v3 = Entry.pop(s);
                    if (v3.wide()) {
                        v2.push(s);
                        v1.push(s);
                        v3.push(s);
                        v2.push(s);
                        v1.push(s);
                    } else {
                        final Entry v4 = Entry.pop(s);
                        v2.push(s);
                        v1.push(s);
                        v4.push(s);
                        v3.push(s);
                        v2.push(s);
                        v1.push(s);
                    }
                }
            }
            case SWAP -> {
                final Entry v1 = Entry.pop(s), v2 = Entry.pop(s);
                v1.push(s);
                v2.push(s);
            }
            default -> {
            }
        }
    }
}
