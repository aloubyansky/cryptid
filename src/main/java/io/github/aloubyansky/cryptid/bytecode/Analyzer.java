package io.github.aloubyansky.cryptid.bytecode;

import io.smallrye.classfile.Annotation;
import io.smallrye.classfile.AnnotationElement;
import io.smallrye.classfile.AnnotationValue;
import io.smallrye.classfile.Attributes;
import io.smallrye.classfile.ClassFile;
import io.smallrye.classfile.ClassModel;
import io.smallrye.classfile.Instruction;
import io.smallrye.classfile.CodeElement;
import io.smallrye.classfile.CodeModel;
import io.smallrye.classfile.Label;
import io.smallrye.classfile.MethodModel;
import io.smallrye.classfile.Opcode;
import io.smallrye.classfile.TypeKind;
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
import java.io.IOException;
import java.lang.constant.ClassDesc;
import java.lang.constant.DirectMethodHandleDesc;
import java.lang.constant.MethodTypeDesc;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Predicate;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;

/**
 * Interprets the bytecode of all methods of a set of classes with {@link AVal}s, recording every
 * call site with the possible values of its receiver and arguments.
 *
 * <p>Field values are analyzed flow-insensitively: a field's value is the union of all values
 * stored into it anywhere, computed to a fixpoint over all classes. That resolves constants held
 * in fields, including assignment cycles between fields.
 *
 * <p>A field read on objects of known allocation sites keeps which objects it was read from: the
 * parameters stored into the field are tagged with those sites ({@link AVal.StoredParam#objects}),
 * so that they resolve through the calls that created and set up those objects, not through every
 * caller of the storing method. A read on objects that only calls to opaque methods return, e.g. a
 * {@code Map.get}, gives nothing, and is counted ({@link #unknownOriginReads}). Reads on other
 * receivers, e.g. {@code this} or a parameter, get the field's value over all objects. The system
 * property {@code cryptid.mergedFields} turns this off, for comparisons.
 *
 * <p>Constants a method returns reach its call sites the same way, in the same fixpoint, where the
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
     *     parameters it returns; unknown for methods returning nothing or a primitive
     */
    public record MethodResult(String className, String method, String sourceFile, List<CallSite> calls, AVal returned) {}

    /** A method's call sites and its returned value, from one interpretation. */
    private record Interpretation(List<CallSite> calls, AVal returned) {}

    private final List<ClassModel> classes = new ArrayList<>();
    private final Map<String, AVal> fields = new HashMap<>();
    /** Whether field reads ignore the receiver, as before fields per allocation site. */
    private static final boolean MERGED_FIELDS = Boolean.getBoolean("cryptid.mergedFields");
    /** Ids of {@code new} sites. */
    private final Set<Integer> allocations = new HashSet<>();
    /** Ids of calls returning an object from a method that isn't analyzed exactly, e.g. {@code Map.get}. */
    private final Set<Integer> opaqueResults = new HashSet<>();
    /** Ids of calls returning an object from a method analyzed exactly -> that method. */
    private final Map<Integer, String> exactResults = new HashMap<>();
    /** Exact method -> the origins of the objects it may return, in its own and callees' terms. */
    private final Map<String, Set<Integer>> returnedObjects = new HashMap<>();
    /** The contracts of the JDK's maps. */
    private static final MapContracts MAPS = MapContracts.load();
    /** Map object -> key -> what was stored under it. */
    private final Map<Integer, Map<Object, AVal>> mapEntries = new HashMap<>();
    /** Map object -> what was stored under keys that aren't known. */
    private final Map<Integer, AVal> mapAnyKey = new HashMap<>();
    /** A map lookup: the map, and the key, in the terms of the method making it. */
    private record Lookup(String method, AVal map, AVal key) {}
    /** Ids of calls to a map's get -> the lookup. */
    private final Map<Integer, Lookup> lookups = new HashMap<>();
    /** Ids of calls to exact methods -> their arguments, as merged over the call's interpretations. */
    private final Map<Integer, AVal[]> exactCallArgs = new HashMap<>();
    /**
     * A lookup whose key is a method's parameters, resolved where the method is called: in {@link
     * AVal.StoredParam#objects}, as ids from {@value #FIRST_PENDING} down.
     */
    private record Pending(int lookup, String method, long params) {}
    private static final int FIRST_PENDING = -2;
    private final Map<Pending, Integer> pendingIds = new HashMap<>();
    private final Map<Integer, Pending> pendings = new HashMap<>();
    /** field of a map type -> the methods reading it that store into maps: where its map gets its entries. */
    private final Map<String, List<String>> mapPutters = new HashMap<>();
    /** Field reads on objects of unknown origin, {@code method#index}. */
    private final Set<String> unknownOriginReads = new HashSet<>();
    /** method -> the constants it may return, and the parameters it may return unchanged */
    private final Map<String, AVal> returns = new HashMap<>();
    /** Methods a call runs exactly: static, private, final, or of a final class. */
    private final Set<String> exactMethods = new HashSet<>();
    /** Whether a field value or a returned value changed in the current round. */
    private boolean changed;
    private int nextId;
    /** Stable ids for allocation and call sites, by method and element index. */
    private final Map<String, Integer> siteIds = new HashMap<>();
    /** method -> the fields it reads, {@code owner.name} as referenced */
    private final Map<String, Set<String>> fieldsRead = new HashMap<>();
    /** method -> the methods it calls, {@code owner.name+descriptor} as referenced */
    private final Map<String, Set<String>> methodsCalled = new HashMap<>();
    /** field, {@code owner.name} as referenced -> the methods storing into it */
    private final Map<String, List<String>> fieldWriters = new HashMap<>();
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
            final Set<String> methods = new HashSet<>();
            for (MethodModel mm : cm.methods()) {
                methods.add(mm.methodName().stringValue() + mm.methodType().stringValue());
            }
            result.put(cm.thisClass().asInternalName(), new ClassInfo(
                    cm.superclass().map(c -> c.asInternalName()).orElse(null),
                    cm.interfaces().stream().map(c -> c.asInternalName()).toList(),
                    Set.copyOf(methods)));
        }
        return result;
    }

    /**
     * Returns the declarations of the classes read, with the annotations of interest.
     *
     * @param ofInterest tests an annotation type's binary name; others are left out
     * @param allMethods whether to include every class and method; otherwise only classes and
     *     methods with an annotation of interest, on them or on a parameter
     * @return the declarations, in class order
     */
    public List<ClassDeclaration> declarations(Predicate<String> ofInterest, boolean allMethods) {
        final List<ClassDeclaration> result = new ArrayList<>();
        for (ClassModel cm : classes) {
            final List<AnnotationInstance> classAnnotations = annotations(
                    cm.findAttribute(Attributes.runtimeVisibleAnnotations()).map(a -> a.annotations()).orElse(List.of()),
                    cm.findAttribute(Attributes.runtimeInvisibleAnnotations()).map(a -> a.annotations()).orElse(List.of()),
                    ofInterest);
            final List<MethodDeclaration> methods = new ArrayList<>();
            for (MethodModel mm : cm.methods()) {
                final List<AnnotationInstance> annotations = annotations(
                        mm.findAttribute(Attributes.runtimeVisibleAnnotations()).map(a -> a.annotations()).orElse(List.of()),
                        mm.findAttribute(Attributes.runtimeInvisibleAnnotations()).map(a -> a.annotations()).orElse(List.of()),
                        ofInterest);
                final List<List<Annotation>> visible = mm.findAttribute(Attributes.runtimeVisibleParameterAnnotations())
                        .map(a -> a.parameterAnnotations()).orElse(List.of());
                final List<List<Annotation>> invisible = mm.findAttribute(Attributes.runtimeInvisibleParameterAnnotations())
                        .map(a -> a.parameterAnnotations()).orElse(List.of());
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
                result.add(new ClassDeclaration(cm.thisClass().asInternalName(), cm.flags().flagsMask(), classAnnotations, methods));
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
        final String d = descriptor.startsWith("L") && descriptor.endsWith(";") ? descriptor.substring(1, descriptor.length() - 1) : descriptor;
        return d.replace('/', '.');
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
        final boolean finalClass = cm.flags().has(AccessFlag.FINAL);
        for (MethodModel mm : cm.methods()) {
            final String name = mm.methodName().stringValue();
            final String method = className + "." + name + mm.methodType().stringValue();
            if (!name.startsWith("<") && (finalClass || mm.flags().has(AccessFlag.STATIC)
                    || mm.flags().has(AccessFlag.PRIVATE) || mm.flags().has(AccessFlag.FINAL))) {
                exactMethods.add(method);
            }
            if (mm.code().isEmpty()) {
                continue;
            }
            final Set<String> reads = new HashSet<>();
            final Set<String> invoked = new HashSet<>();
            final Set<String> mapFields = new HashSet<>();
            boolean puts = false;
            for (CodeElement el : mm.code().get()) {
                if (el instanceof FieldInstruction fi) {
                    final String key = fi.owner().asInternalName() + "." + fi.name().stringValue();
                    switch (fi.opcode()) {
                        case GETSTATIC, GETFIELD -> {
                            reads.add(key);
                            final String type = fi.typeSymbol().descriptorString();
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
                // a map in the field gets its entries from the methods putting into it
                for (String putter : mapPutters.getOrDefault(field, List.of())) {
                    if (result.add(putter)) {
                        todo.add(putter);
                    }
                }
            }
            for (String callee : methodsCalled.getOrDefault(m, Set.of())) {
                if (exactMethods.contains(callee) && result.add(callee)) {
                    todo.add(callee);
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
        final Set<String> result = new HashSet<>();
        for (ClassModel cm : classes) {
            final String className = cm.thisClass().asInternalName();
            for (MethodModel mm : cm.methods()) {
                if (mm.code().isEmpty()) {
                    continue;
                }
                final String method = className + "." + mm.methodName().stringValue() + mm.methodType().stringValue();
                for (CodeElement el : mm.code().get()) {
                    CallSite cs = null;
                    if (el instanceof InvokeInstruction ii) {
                        cs = new CallSite(-1, method, "", ii.owner().asInternalName(), ii.name().stringValue(),
                                ii.type().stringValue(), ii.opcode() == Opcode.INVOKESTATIC, 0, ii.typeSymbol().parameterCount());
                    } else if (el instanceof InvokeDynamicInstruction id) {
                        cs = methodReference(id, method, "", -1, 0);
                    }
                    if (cs != null && test.test(cs)) {
                        result.add(method);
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

    /** Methods whose bytecode couldn't be interpreted, e.g. because of malformed code. */
    public int failedMethods;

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
        List<MethodResult> results = List.of();
        converged = false;
        rounds = 0;
        for (int round = 0; round < 10; round++) {
            rounds++;
            changed = false;
            unknownOriginReads.clear();
            results = new ArrayList<>();
            for (ClassModel cm : classes) {
                final String className = cm.thisClass().asInternalName();
                final String source = sourceFile(cm, className);
                for (MethodModel mm : cm.methods()) {
                    final String method = className + "." + mm.methodName().stringValue() + mm.methodType().stringValue();
                    if (methods != null && !methods.contains(method)) {
                        continue;
                    }
                    final List<CallSite> calls = new ArrayList<>();
                    AVal returned = AVal.UNKNOWN;
                    if (mm.code().isPresent()) {
                        try {
                            final Interpretation in = interpret(method, source, mm, mm.code().get());
                            calls.addAll(in.calls());
                            returned = in.returned();
                        } catch (RuntimeException e) {
                            failedMethods++;
                        }
                    }
                    if (exactMethods.contains(method)) {
                        putReturn(method, returned);
                    }
                    results.add(new MethodResult(className, method, source, calls, returned));
                }
            }
            if (!changed) {
                converged = true;
                break;
            }
        }
        return results;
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

    private static final class State {
        AVal[] locals;
        final ArrayList<AVal> stack = new ArrayList<>();

        State(int locals) {
            this.locals = new AVal[Math.max(locals, 1)];
            Arrays.fill(this.locals, AVal.UNKNOWN);
        }

        State copy() {
            final State s = new State(0);
            s.locals = locals.clone();
            s.stack.addAll(stack);
            return s;
        }

        boolean merge(State o) {
            boolean changed = false;
            if (o.locals.length > locals.length) {
                final int old = locals.length;
                locals = Arrays.copyOf(locals, o.locals.length);
                Arrays.fill(locals, old, locals.length, AVal.UNKNOWN);
                changed = true;
            }
            for (int i = 0; i < o.locals.length; i++) {
                final AVal m = locals[i].merge(o.locals[i]);
                changed |= m != locals[i];
                locals[i] = m;
            }
            for (int i = 0; i < Math.min(stack.size(), o.stack.size()); i++) {
                final AVal m = stack.get(i).merge(o.stack.get(i));
                changed |= m != stack.get(i);
                stack.set(i, m);
            }
            return changed;
        }

        void push(AVal v) {
            stack.add(v);
        }

        AVal pop() {
            return stack.isEmpty() ? AVal.UNKNOWN : stack.remove(stack.size() - 1);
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
            locals[slot] = v.withSize(1);
        }
    }

    private Interpretation interpret(String method, String source, MethodModel mm, CodeModel code) {
        final List<CodeElement> elements = code.elementList();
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
                handlers.add(new int[] {labels.get(ec.tryStart()), labels.get(ec.tryEnd()), labels.get(ec.handler())});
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
            entry.store(slot, AVal.param(p, size));
            slot += size;
        }

        final State[] states = new State[elements.size()];
        states[0] = entry;
        final Deque<Integer> work = new ArrayDeque<>();
        work.add(0);
        final Map<Integer, CallSite> calls = new LinkedHashMap<>();
        AVal returned = AVal.UNKNOWN;
        final Map<Integer, Integer> newSites = new HashMap<>();

        while (!work.isEmpty()) {
            final int start = work.poll();
            final State s = states[start].copy();
            for (int i = start; i < elements.size(); i++) {
                final CodeElement el = elements.get(i);
                if (i != start && el instanceof LabelTarget) {
                    flow(states, work, i, s);
                    break;
                }
                for (int[] h : handlers) {
                    if (i >= h[0] && i < h[1]) {
                        final State hs = new State(0);
                        hs.locals = s.locals.clone();
                        hs.push(AVal.UNKNOWN);
                        flow(states, work, h[2], hs);
                    }
                }
                if (el instanceof LoadInstruction li) {
                    s.push(s.load(li.slot()).withSize(li.typeKind().slotSize()));
                } else if (el instanceof StoreInstruction si) {
                    s.store(si.slot(), s.pop());
                } else if (el instanceof ConstantInstruction ci) {
                    s.push(constant(ci));
                } else if (el instanceof OperatorInstruction oi) {
                    operator(s, oi);
                } else if (el instanceof ConvertInstruction ci) {
                    s.pop();
                    s.push(AVal.unknown(ci.toType().slotSize()));
                } else if (el instanceof StackInstruction si) {
                    stack(s, si.opcode());
                } else if (el instanceof FieldInstruction fi) {
                    field(s, fi, method, i);
                } else if (el instanceof InvokeInstruction ii) {
                    invoke(s, ii, method, source, i, lines[i], calls, newSites);
                    final String name = className(previousInstruction(elements, i), ii);
                    if (name != null) {
                        s.pop();
                        s.push(AVal.constant(name, 1));
                    }
                } else if (el instanceof InvokeDynamicInstruction id) {
                    invokeDynamic(s, id, method, source, i, lines[i], calls);
                } else if (el instanceof NewObjectInstruction n) {
                    final int id = siteId(method, i);
                    newSites.put(id, i);
                    allocations.add(id);
                    s.push(AVal.origin(id));
                } else if (el instanceof NewPrimitiveArrayInstruction n) {
                    s.pop();
                    s.push(AVal.UNKNOWN);
                } else if (el instanceof NewReferenceArrayInstruction n) {
                    s.pop();
                    s.push(AVal.UNKNOWN);
                } else if (el instanceof NewMultiArrayInstruction n) {
                    for (int d = 0; d < n.dimensions(); d++) {
                        s.pop();
                    }
                    s.push(AVal.UNKNOWN);
                } else if (el instanceof ArrayLoadInstruction al) {
                    s.pop();
                    s.pop();
                    s.push(AVal.unknown(al.typeKind().slotSize()));
                } else if (el instanceof ArrayStoreInstruction as) {
                    final AVal value = s.pop();
                    s.pop();
                    s.pop();
                    // array initializer idiom (new array, dup, index, value, store): the array
                    // left on the stack collects its elements' constants
                    if (!s.stack.isEmpty() && !value.consts().isEmpty() && !value.anyConst()) {
                        final int top = s.stack.size() - 1;
                        s.stack.set(top, s.stack.get(top).merge(AVal.constants(value.consts())));
                    }
                } else if (el instanceof TypeCheckInstruction tc) {
                    final AVal v = s.pop();
                    s.push(tc.opcode() == Opcode.CHECKCAST ? v : AVal.UNKNOWN);
                } else if (el instanceof MonitorInstruction m) {
                    s.pop();
                } else if (el instanceof BranchInstruction bi) {
                    switch (bi.opcode()) {
                        case GOTO, GOTO_W -> {}
                        case IF_ICMPEQ, IF_ICMPNE, IF_ICMPLT, IF_ICMPGE, IF_ICMPGT, IF_ICMPLE, IF_ACMPEQ, IF_ACMPNE -> {
                            s.pop();
                            s.pop();
                        }
                        default -> s.pop();
                    }
                    flow(states, work, labels.get(bi.target()), s);
                    if (bi.opcode() == Opcode.GOTO || bi.opcode() == Opcode.GOTO_W) {
                        i = elements.size();
                    }
                } else if (el instanceof LookupSwitchInstruction ls) {
                    s.pop();
                    flow(states, work, labels.get(ls.defaultTarget()), s);
                    for (SwitchCase c : ls.cases()) {
                        flow(states, work, labels.get(c.target()), s);
                    }
                    i = elements.size();
                } else if (el instanceof TableSwitchInstruction ts) {
                    s.pop();
                    flow(states, work, labels.get(ts.defaultTarget()), s);
                    for (SwitchCase c : ts.cases()) {
                        flow(states, work, labels.get(c.target()), s);
                    }
                    i = elements.size();
                } else if (el instanceof ReturnInstruction r) {
                    if (r.opcode() == Opcode.ARETURN && !s.stack.isEmpty()) {
                        returned = returned.merge(s.stack.get(s.stack.size() - 1));
                    }
                    i = elements.size();
                } else if (el instanceof ThrowInstruction t) {
                    i = elements.size();
                } else if (el instanceof DiscontinuedInstruction d) {
                    i = elements.size();
                }
            }
        }
        return new Interpretation(new ArrayList<>(calls.values()), returned);
    }

    private static void flow(State[] states, Deque<Integer> work, Integer target, State s) {
        if (target == null) {
            return;
        }
        if (states[target] == null) {
            states[target] = s.copy();
            work.add(target);
        } else if (states[target].merge(s)) {
            work.add(target);
        }
    }

    /** The instruction before an element, skipping labels and line numbers; {@code null} if none. */
    private static CodeElement previousInstruction(List<CodeElement> elements, int i) {
        for (int j = i - 1; j >= 0; j--) {
            final CodeElement el = elements.get(j);
            if (el instanceof LabelTarget) {
                return null;
            }
            if (el instanceof Instruction) {
                return el;
            }
        }
        return null;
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
                || cd.isPrimitive() || ii.opcode() != Opcode.INVOKEVIRTUAL || !ii.owner().asInternalName().equals("java/lang/Class")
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
        final int size = ci.typeKind().slotSize();
        if (v instanceof String || v instanceof Integer || v instanceof Long || v instanceof Float || v instanceof Double) {
            return AVal.constant(v, size);
        }
        return AVal.unknown(size);
    }

    private static void operator(State s, OperatorInstruction oi) {
        s.pop();
        switch (oi.opcode()) {
            case INEG, LNEG, FNEG, DNEG, ARRAYLENGTH -> {}
            default -> s.pop();
        }
        switch (oi.opcode()) {
            case LCMP, FCMPL, FCMPG, DCMPL, DCMPG, ARRAYLENGTH -> s.push(AVal.UNKNOWN);
            default -> s.push(AVal.unknown(oi.typeKind().slotSize()));
        }
    }

    private void field(State s, FieldInstruction fi, String method, int index) {
        final String key = fi.owner().asInternalName() + "." + fi.name().stringValue();
        final int size = TypeKind.from(fi.typeSymbol()).slotSize();
        switch (fi.opcode()) {
            case GETSTATIC -> {
                final AVal v = fields.get(key);
                if (v != null) {
                    s.push(v.withSize(size));
                } else if (!analyzedClasses.contains(fi.owner().asInternalName())) {
                    // a library constant without a known value, e.g. MLKEMParameters.ml_kem_1024:
                    // sonar-cryptography's mappers recognize such constants by their name
                    s.push(AVal.constant(fi.name().stringValue(), size));
                } else {
                    s.push(AVal.unknown(size));
                }
            }
            case GETFIELD -> {
                final AVal receiver = s.pop();
                s.push(read(fields.getOrDefault(key, AVal.UNKNOWN), receiver, method, method + "#" + index).withSize(size));
            }
            case PUTSTATIC -> putField(key, s.pop(), method);
            default -> {
                putField(key, s.pop(), method);
                s.pop();
            }
        }
    }

    /**
     * A field's value as read on a receiver: for objects of known allocation sites, with the stored
     * parameters tagged with those sites; for objects only opaque calls return, nothing; otherwise
     * the value over all objects.
     */
    private AVal read(AVal value, AVal receiver, String method, String at) {
        if (MERGED_FIELDS || receiver.params() != 0 || !receiver.stored().isEmpty()) {
            return value;
        }
        if (receiver.origins().isEmpty()) {
            // on this: tagged with the receiver, which a call to the method, e.g. a getter's, replaces
            return receiver.self() ? tag(value, List.of(AVal.RECEIVER)) : value;
        }
        if (receiver.self()) {
            return value;
        }
        final Set<Integer> found = new HashSet<>();
        for (int o : receiver.origins()) {
            if (!objects(o, found, new HashSet<>(), method, v -> v)) {
                return value;
            }
        }
        if (found.isEmpty()) {
            unknownOriginReads.add(at);
            return AVal.UNKNOWN;
        }
        return tag(value, sorted(found));
    }

    private static List<Integer> sorted(Set<Integer> ids) {
        final List<Integer> l = new ArrayList<>(ids);
        l.sort(null);
        return List.copyOf(l);
    }

    /** A field's value with its untagged stored parameters tagged with objects. */
    private static AVal tag(AVal value, List<Integer> objects) {
        final Set<AVal.StoredParam> tagged = new HashSet<>();
        for (AVal.StoredParam p : value.stored()) {
            tagged.add(p.objects().isEmpty() ? new AVal.StoredParam(p.method(), p.index(), List.copyOf(objects)) : p);
        }
        return new AVal(value.consts(), value.anyConst(), 0, AVal.union(Set.of(), tagged), value.origins(), false);
    }

    /**
     * What an exact method returned, as seen by a call to it: stored parameters tagged with the
     * callee's receiver are tagged with the call's receiver objects instead, and those tagged with
     * lookups keyed by the callee's parameters with the objects stored under the call's arguments.
     * Tags that resolve to nothing drop the parameter, counted as a read of unknown origin; a
     * receiver whose objects aren't known leaves the parameter any object's.
     */
    private AVal onCall(AVal returned, AVal receiver, AVal[] args, String callee, String method, String at) {
        if (returned.stored().stream().noneMatch(p -> p.objects().stream().anyMatch(o -> o == AVal.RECEIVER
                || (o <= FIRST_PENDING && pendings.get(o).method().equals(callee))))) {
            return returned;
        }
        List<Integer> receiverObjects = null;
        if (receiver.self() && receiver.origins().isEmpty() && receiver.params() == 0 && receiver.stored().isEmpty()) {
            receiverObjects = List.of(AVal.RECEIVER);
        } else if (!receiver.self() && !receiver.origins().isEmpty() && receiver.params() == 0
                && receiver.stored().isEmpty()) {
            final Set<Integer> found = new HashSet<>();
            boolean known = true;
            for (int o : receiver.origins()) {
                known &= objects(o, found, new HashSet<>(), method, v -> v);
            }
            if (known) {
                receiverObjects = sorted(found);
            }
        }
        final Set<AVal.StoredParam> stored = new HashSet<>();
        for (AVal.StoredParam p : returned.stored()) {
            final Set<Integer> objects = new HashSet<>();
            boolean anyObject = false;
            for (int o : p.objects()) {
                if (o == AVal.RECEIVER) {
                    if (receiverObjects == null) {
                        anyObject = true;
                    } else {
                        objects.addAll(receiverObjects);
                    }
                } else if (o <= FIRST_PENDING && pendings.get(o).method().equals(callee)) {
                    final Pending pending = pendings.get(o);
                    final AVal key = substitute(new AVal(Set.of(), false, pending.params(), Set.of(), Set.of(), false), args);
                    lookupObjects(pending.lookup(), key, objects, new HashSet<>(), method);
                } else {
                    objects.add(o);
                }
            }
            if (anyObject || p.objects().isEmpty()) {
                stored.add(new AVal.StoredParam(p.method(), p.index()));
            } else if (objects.isEmpty()) {
                unknownOriginReads.add(at);
            } else {
                stored.add(new AVal.StoredParam(p.method(), p.index(), sorted(objects)));
            }
        }
        return new AVal(returned.consts(), returned.anyConst(), returned.params(), AVal.union(Set.of(), stored),
                returned.origins(), returned.wide(), returned.self());
    }

    /**
     * A value of a callee, e.g. a lookup's key, in the terms of the caller: its parameters replaced
     * with the call's arguments.
     */
    private static AVal substitute(AVal v, AVal[] args) {
        AVal result = new AVal(v.consts(), v.anyConst(), 0, Set.of(), Set.of(), false);
        for (int p = 0; p < AVal.MAX_PARAMS && p < args.length; p++) {
            if ((v.params() & (1L << p)) != 0) {
                result = result.merge(new AVal(args[p].consts(), args[p].anyConst(), args[p].params(), Set.of(), Set.of(), false));
            }
        }
        return result;
    }

    /**
     * Collects the allocation sites an origin may be: itself for a {@code new}; for a map lookup,
     * the objects stored under its key; none for the result of another opaque call; for the result
     * of an exact method, the objects that method returns, its lookups keyed by the call's
     * arguments. A lookup keyed by a parameter of the method the objects are collected for adds a
     * pending id, resolved where that method is called.
     *
     * @param in the method whose parameters values are in terms of, after {@code toIn}
     * @param toIn turns a value of the method the origin is in into one of {@code in}
     * @return {@code false} if the origin's objects aren't known, e.g. an exact method returning
     *     what it was given
     */
    private boolean objects(int origin, Set<Integer> found, Set<Integer> visited, String in, UnaryOperator<AVal> toIn) {
        if (!visited.add(origin)) {
            return true;
        }
        if (allocations.contains(origin)) {
            found.add(origin);
            return true;
        }
        final Lookup lookup = lookups.get(origin);
        if (lookup != null) {
            lookupObjects(origin, toIn.apply(lookup.key()), found, visited, in);
            return true;
        }
        if (opaqueResults.contains(origin)) {
            return true;
        }
        final String callee = exactResults.get(origin);
        if (callee == null) {
            return false;
        }
        final AVal r = returns.get(callee);
        if (r != null && r.params() != 0) {
            // returns what it's given: those objects aren't followed
            return false;
        }
        final AVal[] args = exactCallArgs.get(origin);
        final UnaryOperator<AVal> inCaller = args == null ? toIn : v -> toIn.apply(substitute(v, args));
        // none yet in this round: later rounds add them, as for fields and returned constants
        final Set<Integer> returned = returnedObjects.getOrDefault(callee, Set.of());
        for (int o : new ArrayList<>(returned)) {
            if (!objects(o, found, visited, in, inCaller)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Collects the objects a lookup may return for a key: those stored under its constants, and
     * under keys that aren't known; a pending id for its parameters; none for a key that isn't
     * known, as for any object of unknown origin.
     */
    private void lookupObjects(int lookup, AVal key, Set<Integer> found, Set<Integer> visited, String in) {
        final Lookup l = lookups.get(lookup);
        if (key.params() != 0 && in != null) {
            final Pending p = new Pending(lookup, in, key.params());
            found.add(pendingIds.computeIfAbsent(p, k -> {
                final int id = FIRST_PENDING - pendings.size();
                pendings.put(id, k);
                return id;
            }));
        }
        if (key.consts().isEmpty() || key.anyConst()) {
            return;
        }
        final Set<Integer> maps = new HashSet<>();
        for (int o : l.map().origins()) {
            objects(o, maps, new HashSet<>(), null, v -> v);
        }
        for (int map : sorted(maps)) {
            if (map < 0) {
                continue;
            }
            final List<AVal> values = new ArrayList<>();
            for (Object k : key.consts()) {
                final AVal v = mapEntries.getOrDefault(map, Map.of()).get(k);
                if (v != null) {
                    values.add(v);
                }
            }
            final AVal any = mapAnyKey.get(map);
            if (any != null) {
                values.add(any);
            }
            for (AVal v : values) {
                for (int o : v.origins()) {
                    objects(o, found, visited, null, x -> x);
                }
            }
        }
    }

    /**
     * Records a put into the maps a receiver may be: the value's objects under each constant of
     * the key, or under any key if the key isn't known.
     */
    private void putEntry(AVal receiver, AVal key, AVal value, String method) {
        if (value.origins().isEmpty()) {
            return;
        }
        final Set<Integer> maps = new HashSet<>();
        for (int o : receiver.origins()) {
            objects(o, maps, new HashSet<>(), null, v -> v);
        }
        final AVal stored = new AVal(Set.of(), false, 0, Set.of(), value.origins(), false);
        for (int map : maps) {
            if (map < 0) {
                continue;
            }
            if (key.consts().isEmpty() || key.anyConst()) {
                changed |= merge(mapAnyKey, map, stored);
            } else {
                final Map<Object, AVal> entries = mapEntries.computeIfAbsent(map, k -> new HashMap<>());
                for (Object k : key.consts()) {
                    changed |= merge(entries, k, stored);
                }
            }
        }
    }

    private static <K> boolean merge(Map<K, AVal> map, K key, AVal value) {
        final AVal prev = map.get(key);
        final AVal merged = prev == null ? value : prev.merge(value);
        if (prev == null || merged != prev) {
            map.put(key, merged);
            return true;
        }
        return false;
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
     *     their string order; empty if the map has no entry with a constant key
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
        final Flow.ObjectCalls calls = new Flow.ObjectCalls(results);
        final Map<Object, Map<String, Set<Object>>> registry = new TreeMap<>(Comparator.comparing(String::valueOf));
        final AVal map = fields.get(mapField);
        if (map == null) {
            return registry;
        }
        final Set<Integer> maps = new HashSet<>();
        for (int o : map.origins()) {
            objects(o, maps, new HashSet<>(), null, v -> v);
        }
        for (int m : sorted(maps)) {
            for (Map.Entry<Object, AVal> e : mapEntries.getOrDefault(m, Map.of()).entrySet()) {
                final Set<Integer> stored = new HashSet<>();
                for (int o : e.getValue().origins()) {
                    objects(o, stored, new HashSet<>(), null, v -> v);
                }
                final Map<String, Set<Object>> row = registry.computeIfAbsent(e.getKey(), k -> new TreeMap<>());
                for (String field : valueFields) {
                    final Set<Object> consts = row.computeIfAbsent(field, k -> new TreeSet<>(Comparator.comparing(String::valueOf)));
                    final AVal value = fields.getOrDefault(field, AVal.UNKNOWN);
                    for (AVal.StoredParam p : value.stored()) {
                        for (int o : sorted(stored)) {
                            if (o < 0) {
                                continue;
                            }
                            final List<Callers.Hit> hits = new ArrayList<>();
                            calls.expand(new AVal.StoredParam(p.method(), p.index(), List.of(o)), null, "", new HashSet<>(), hits,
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
     * The field reads on objects of unknown origin, which give nothing: {@code method#index}.
     *
     * @return the reads, in no particular order
     */
    public Set<String> unknownOriginReads() {
        return Collections.unmodifiableSet(unknownOriginReads);
    }

    /**
     * Merges a stored value into a field's. The storing method's parameters become {@link
     * AVal.StoredParam}s: a method reading the field has parameters of its own.
     */
    private void putField(String key, AVal stored, String method) {
        final Set<AVal.StoredParam> params = new HashSet<>();
        for (int p = 0; p < AVal.MAX_PARAMS; p++) {
            if ((stored.params() & (1L << p)) != 0) {
                params.add(new AVal.StoredParam(method, p));
            }
        }
        // a field read on this, stored elsewhere: its receiver is no longer this method's
        final Set<AVal.StoredParam> kept = new HashSet<>();
        for (AVal.StoredParam p : stored.stored()) {
            kept.add(p.objects().contains(AVal.RECEIVER) ? new AVal.StoredParam(p.method(), p.index()) : p);
        }
        final AVal v = new AVal(stored.consts(), stored.anyConst(), 0, AVal.union(AVal.ordered(kept), params), stored.origins(), false);
        final AVal prev = fields.get(key);
        final AVal merged = prev == null ? v : prev.merge(v);
        if (prev == null || merged != prev) {
            fields.put(key, merged);
            changed = true;
        }
    }

    /** Records what a method returns: its constants and parameters, not its own objects. */
    private void putReturn(String method, AVal returned) {
        if (!returned.origins().isEmpty()) {
            final Set<Integer> prev = returnedObjects.computeIfAbsent(method, k -> new HashSet<>());
            if (prev.addAll(returned.origins())) {
                changed = true;
            }
        }
        final AVal v = new AVal(returned.consts(), returned.anyConst(), returned.params(), returned.stored(), Set.of(), false);
        final AVal prev = returns.get(method);
        final AVal merged = prev == null ? v : prev.merge(v);
        if (prev == null || merged != prev) {
            returns.put(method, merged);
            changed = true;
        }
    }

    /**
     * What a call returns, as far as known from the method it runs: its constants, and the
     * arguments it returns unchanged, with their constants and the caller's parameters.
     */
    private AVal returnedBy(InvokeInstruction ii, AVal[] args, AVal receiver, String method, String at) {
        final String key = ii.owner().asInternalName() + "." + ii.name().stringValue() + ii.type().stringValue();
        final AVal returned = returns.get(key);
        if (returned == null) {
            return AVal.UNKNOWN;
        }
        final AVal r = MERGED_FIELDS ? returned : onCall(returned, receiver, args, key, method, at);
        AVal result = new AVal(r.consts(), r.anyConst(), 0, r.stored(), Set.of(), false);
        for (int p = 0; p < args.length && p < AVal.MAX_PARAMS; p++) {
            if ((r.params() & (1L << p)) != 0) {
                result = result.merge(new AVal(args[p].consts(), args[p].anyConst(), args[p].params(), args[p].stored(), Set.of(), false));
            }
        }
        return result;
    }

    private void invoke(State s, InvokeInstruction ii, String method, String source, int index, int line,
            Map<Integer, CallSite> calls, Map<Integer, Integer> newSites) {
        final MethodTypeDesc t = ii.typeSymbol();
        final AVal[] args = new AVal[t.parameterCount()];
        for (int p = args.length - 1; p >= 0; p--) {
            args[p] = s.pop().withSize(1);
        }
        final boolean isStatic = ii.opcode() == Opcode.INVOKESTATIC;
        final AVal receiver = isStatic ? AVal.UNKNOWN : s.pop();
        final String name = ii.name().stringValue();

        final int id = siteId(method, index);
        final CallSite cs = calls.computeIfAbsent(index, k -> new CallSite(id, method, source,
                ii.owner().asInternalName(), name, ii.type().stringValue(), isStatic, line, args.length));
        cs.receiver = cs.receiver.merge(receiver);
        for (int p = 0; p < args.length; p++) {
            cs.args[p] = cs.args[p].merge(args[p]);
        }

        AVal result = AVal.origin(id);
        if (name.equals("<init>")) {
            // the constructor creates the object allocated by the matching 'new'
            for (int o : receiver.origins()) {
                if (newSites.containsKey(o)) {
                    cs.created = o;
                }
            }
        } else if (!t.returnType().descriptorString().equals("V")) {
            cs.created = id;
            final String callee = ii.owner().asInternalName() + "." + name + ii.type().stringValue();
            final MapContracts.Method contract = MERGED_FIELDS ? null
                    : MAPS.match(ii.owner().asInternalName(), name, ii.type().stringValue());
            if (exactMethods.contains(callee)) {
                exactResults.put(id, callee);
                exactCallArgs.put(id, cs.args);
            } else {
                opaqueResults.add(id);
            }
            if (contract != null && contract.kind() == MapContracts.Kind.get && contract.key() < args.length) {
                lookups.put(id, new Lookup(method, cs.receiver, cs.args[contract.key()]));
            } else if (contract != null && contract.value() != null && contract.value() < args.length) {
                putEntry(cs.receiver, cs.args[contract.key()], cs.args[contract.value()], method);
            }
            result = stringResult(cs, receiver, args).merge(returnedBy(ii, args, receiver, method, method + "#" + index));
        }
        if (!t.returnType().descriptorString().equals("V")) {
            s.push(result.withSize(TypeKind.from(t.returnType()).slotSize()));
        }
    }

    /**
     * Folds a few common {@code String} methods on constant receivers, e.g. {@code
     * "AES".toUpperCase()}; other calls return a new object.
     */
    private static AVal stringResult(CallSite cs, AVal receiver, AVal[] args) {
        if (cs.owner.equals("java/lang/String") && receiver.single() instanceof String str) {
            switch (cs.name) {
                case "toUpperCase", "toLowerCase", "trim", "intern", "toString" -> {
                    if (args.length == 0 || cs.name.startsWith("to") && args.length == 1) {
                        final String v = switch (cs.name) {
                            case "toUpperCase" -> str.toUpperCase(Locale.ROOT);
                            case "toLowerCase" -> str.toLowerCase(Locale.ROOT);
                            case "trim" -> str.trim();
                            default -> str;
                        };
                        return AVal.constant(v, 1);
                    }
                }
                default -> {}
            }
        }
        if (cs.owner.equals("java/lang/String") && cs.name.equals("valueOf") && args.length == 1 && args[0].single() != null) {
            return AVal.constant(String.valueOf(args[0].single()), 1);
        }
        return AVal.origin(cs.id);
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
        }
        if (t.returnType().descriptorString().equals("V")) {
            return;
        }
        AVal result = AVal.unknown(TypeKind.from(t.returnType()).slotSize());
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
            if (ok) {
                result = AVal.constant(sb.toString(), 1);
            }
        }
        s.push(result);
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
        if (constructor || !descriptor.endsWith(")V")) {
            cs.created = site;
        }
        return cs;
    }

    private static void stack(State s, Opcode op) {
        switch (op) {
            case POP -> s.pop();
            case POP2 -> {
                if (!s.pop().wide()) {
                    s.pop();
                }
            }
            case DUP -> {
                final AVal v = s.pop();
                s.push(v);
                s.push(v);
            }
            case DUP_X1 -> {
                final AVal v1 = s.pop(), v2 = s.pop();
                s.push(v1);
                s.push(v2);
                s.push(v1);
            }
            case DUP_X2 -> {
                final AVal v1 = s.pop(), v2 = s.pop();
                if (v2.wide()) {
                    s.push(v1);
                    s.push(v2);
                    s.push(v1);
                } else {
                    final AVal v3 = s.pop();
                    s.push(v1);
                    s.push(v3);
                    s.push(v2);
                    s.push(v1);
                }
            }
            case DUP2 -> {
                final AVal v1 = s.pop();
                if (v1.wide()) {
                    s.push(v1);
                    s.push(v1);
                } else {
                    final AVal v2 = s.pop();
                    s.push(v2);
                    s.push(v1);
                    s.push(v2);
                    s.push(v1);
                }
            }
            case DUP2_X1 -> {
                final AVal v1 = s.pop();
                if (v1.wide()) {
                    final AVal v2 = s.pop();
                    s.push(v1);
                    s.push(v2);
                    s.push(v1);
                } else {
                    final AVal v2 = s.pop(), v3 = s.pop();
                    s.push(v2);
                    s.push(v1);
                    s.push(v3);
                    s.push(v2);
                    s.push(v1);
                }
            }
            case DUP2_X2 -> {
                final AVal v1 = s.pop();
                if (v1.wide()) {
                    final AVal v2 = s.pop();
                    if (v2.wide()) {
                        s.push(v1);
                        s.push(v2);
                        s.push(v1);
                    } else {
                        final AVal v3 = s.pop();
                        s.push(v1);
                        s.push(v3);
                        s.push(v2);
                        s.push(v1);
                    }
                } else {
                    final AVal v2 = s.pop(), v3 = s.pop();
                    if (v3.wide()) {
                        s.push(v2);
                        s.push(v1);
                        s.push(v3);
                        s.push(v2);
                        s.push(v1);
                    } else {
                        final AVal v4 = s.pop();
                        s.push(v2);
                        s.push(v1);
                        s.push(v4);
                        s.push(v3);
                        s.push(v2);
                        s.push(v1);
                    }
                }
            }
            case SWAP -> {
                final AVal v1 = s.pop(), v2 = s.pop();
                s.push(v1);
                s.push(v2);
            }
            default -> {}
        }
    }
}
