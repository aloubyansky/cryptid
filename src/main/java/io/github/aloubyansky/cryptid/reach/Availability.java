package io.github.aloubyansky.cryptid.reach;

import java.lang.constant.ClassDesc;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.Collection;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import org.jboss.logging.Logger;

import io.github.aloubyansky.cryptid.CodeLocation;
import io.github.aloubyansky.cryptid.MethodId;
import io.github.aloubyansky.cryptid.program.CallGraph;
import io.github.aloubyansky.cryptid.program.ClassInfo;
import io.github.aloubyansky.cryptid.program.Hierarchy;
import io.github.aloubyansky.cryptid.program.Program;
import io.smallrye.classfile.ClassFile;
import io.smallrye.classfile.ClassModel;
import io.smallrye.classfile.CodeElement;
import io.smallrye.classfile.CodeModel;
import io.smallrye.classfile.Label;
import io.smallrye.classfile.MethodModel;
import io.smallrye.classfile.Opcode;
import io.smallrye.classfile.constantpool.ClassEntry;
import io.smallrye.classfile.extras.reflect.AccessFlag;
import io.smallrye.classfile.instruction.BranchInstruction;
import io.smallrye.classfile.instruction.ConstantInstruction;
import io.smallrye.classfile.instruction.DiscontinuedInstruction;
import io.smallrye.classfile.instruction.ExceptionCatch;
import io.smallrye.classfile.instruction.FieldInstruction;
import io.smallrye.classfile.instruction.InvokeInstruction;
import io.smallrye.classfile.instruction.LabelTarget;
import io.smallrye.classfile.instruction.LineNumber;
import io.smallrye.classfile.instruction.LookupSwitchInstruction;
import io.smallrye.classfile.instruction.NewMultiArrayInstruction;
import io.smallrye.classfile.instruction.NewObjectInstruction;
import io.smallrye.classfile.instruction.NewReferenceArrayInstruction;
import io.smallrye.classfile.instruction.ReturnInstruction;
import io.smallrye.classfile.instruction.SwitchCase;
import io.smallrye.classfile.instruction.TableSwitchInstruction;
import io.smallrye.classfile.instruction.ThrowInstruction;

/**
 * The code that can't run because classes it needs are missing: in neither the analyzed artifacts
 * nor the JDK, e.g. Bouncy Castle's FIPS classes a distribution leaves out.
 *
 * <p>
 * Only what the JVM guarantees on every implementation counts (JVMS §5.3, §5.4.3, §6.5).
 * Loading a class resolves its superclass and interfaces, so a class with a missing supertype
 * can't be used. An instruction resolving a symbolic reference to a missing class, {@code new},
 * field access, method invocation, {@code anewarray}, {@code multianewarray} and {@code ldc} of a
 * class, throws {@code NoClassDefFoundError} there: control continues only to a handler catching
 * it. {@code checkcast} and {@code instanceof} resolve only for a non-null value, so they don't
 * count; neither does what a verifier may load, which the specification leaves to the
 * implementation.
 *
 * <p>
 * In each method, the instructions control reaches from the entry with those as dead ends are
 * the ones that can run; a call elsewhere can't. A method none of whose returns is reached never
 * returns normally, and a call to it ({@code invokestatic}, {@code invokespecial}) is a dead end
 * in turn, to a fixpoint. A class whose static initializer never returns can't be used, and one
 * none of whose constructors returns has no instances, so its instance methods never run;
 * subclasses' constructors, which call one of its constructors, never return either.
 *
 * <p>
 * Not covered: objects created without a constructor, e.g. by deserialization, and code that
 * calls a missing class only on some paths, which may run.
 */
public final class Availability {

    private static final Logger log = Logger.getLogger(Availability.class);

    /** Catch types a handler takes the errors of resolution and initialization with; {@code null} for any. */
    private static final Set<String> LINKAGE_CATCHES = Set.of("java/lang/Throwable", "java/lang/Error",
            "java/lang/LinkageError",
            "java/lang/NoClassDefFoundError", "java/lang/ExceptionInInitializerError");

    /** No code is known not to run. */
    public static final Availability ALL = new Availability(Set.of(), Map.of(), Set.of(), Map.of(), Map.of(), 0);

    /**
     * The calls a method makes that can't run.
     *
     * @param unreachable the calls control can't reach, {@code line:owner.name+descriptor}
     * @param reachable the calls it can reach, likewise: a key in both may run
     * @param missing the missing classes stopping them, binary names
     */
    private record Gaps(Set<String> unreachable, Set<String> reachable, List<String> missing) {
    }

    private final Set<String> missing;
    /** internal class name -> the missing classes it can't be used without, binary names */
    private final Map<String, List<String>> unusable;
    /** internal names of the classes without instances */
    private final Set<String> noInstances;
    /** method key -> the missing classes it can't run without: the instance methods of classes without instances */
    private final Map<String, List<String>> methods;
    private final Map<String, Gaps> gaps;
    private final int walked;

    private Availability(Set<String> missing, Map<String, List<String>> unusable, Set<String> noInstances,
            Map<String, List<String>> methods, Map<String, Gaps> gaps, int walked) {
        this.missing = missing;
        this.unusable = unusable;
        this.noInstances = noInstances;
        this.methods = methods;
        this.gaps = gaps;
        this.walked = walked;
    }

    /**
     * Finds what can't run in a program: the walk starts at the classes referencing missing ones,
     * as the artifacts declare.
     *
     * @param program the program
     * @return what can't run
     */
    public static Availability of(Program program) {
        final long t0 = System.currentTimeMillis();
        final Set<String> referencing = new TreeSet<>();
        final Set<String> missing = new HashSet<>();
        for (Program.Artifact a : program.artifacts()) {
            final Map<String, Set<String>> references = a.declarations().missingReferences();
            referencing.addAll(references.keySet());
            references.values().forEach(missing::addAll);
        }
        final Availability result = missing.isEmpty() ? ALL
                : new Computation(missing, program).run(referencing, program.classNames());
        log.infof("Availability: %d classes missing, referenced by %d classes; %d classes walked, %d can't be used,"
                + " %d methods of classes without instances, %d methods with calls that can't run, in %d ms",
                missing.size(), referencing.size(), result.walked, result.unusable.size(), result.methods.size(),
                result.gaps.size(), System.currentTimeMillis() - t0);
        return result;
    }

    /** A method as the class table and the call graph name it: {@code owner.name+descriptor}, internal names. */
    static String key(MethodId m) {
        return m.className().replace('.', '/') + "." + m.name() + m.descriptor();
    }

    /** The fixpoint over the classes walked. */
    private static final class Computation {
        private final Program program;
        private final Hierarchy classes;
        /** internal class name -> the missing classes, internal names, it can't be used without; the missing ones themselves */
        private final Map<String, Set<String>> dead = new HashMap<>();
        /** method key -> the missing classes it never returns normally without */
        private final Map<String, Set<String>> never = new HashMap<>();
        private final Map<String, List<String>> methods = new HashMap<>();
        private final Set<String> noInstances = new HashSet<>();
        private final Map<String, Gaps> gaps = new HashMap<>();
        private final Set<String> missing;
        private Map<String, List<String>> subclasses;
        private Collection<String> analyzed;
        private int walked;

        Computation(Set<String> missing, Program program) {
            this.missing = missing;
            this.program = program;
            this.classes = program.classes();
            for (String m : missing) {
                dead.put(m, Set.of(m));
            }
        }

        /** The classes whose methods call a method, by its declaring key, internal names. */
        private Collection<String> callers(String key) {
            final CallGraph calls = program.calls();
            final Set<String> result = new TreeSet<>();
            for (int m : calls.methods(key)) {
                for (int caller : calls.callers(m)) {
                    final String k = calls.methodKey(caller);
                    result.add(k.substring(0, k.indexOf('.')));
                }
            }
            return result;
        }

        /** A class's class file, of its first copy; {@code null} if it can't be read. */
        private byte[] read(String c) {
            final List<String> in = classes.artifacts(c);
            return in.isEmpty() ? null : program.jars().read(program.artifact(in.get(0)).jar(), c);
        }

        Availability run(Collection<String> referencing, Collection<String> analyzed) {
            this.analyzed = analyzed;
            // classes with a missing supertype, along the chains
            final Map<String, Set<String>> bySupertype = new HashMap<>();
            for (String c : analyzed) {
                final Set<String> roots = supertypeRoots(c, bySupertype, new HashSet<>());
                if (!roots.isEmpty()) {
                    dead.put(c, roots);
                }
            }
            final Deque<String> todo = new ArrayDeque<>(new TreeSet<>(referencing));
            final Set<String> queued = new HashSet<>(todo);
            while (!todo.isEmpty()) {
                final String c = todo.poll();
                queued.remove(c);
                if (dead.containsKey(c)) {
                    continue;
                }
                for (String next : walk(c)) {
                    if (queued.add(next)) {
                        todo.add(next);
                    }
                }
            }
            final Map<String, List<String>> unusable = new HashMap<>();
            dead.forEach((c, roots) -> {
                if (!missing.contains(c)) {
                    unusable.put(c, binaryNames(roots));
                }
            });
            final Set<String> missingNames = new TreeSet<>();
            missing.forEach(m -> missingNames.add(m.replace('/', '.')));
            return new Availability(Set.copyOf(missingNames), unusable, noInstances, methods, gaps, walked);
        }

        /** The missing classes along a class's supertype chains. */
        private Set<String> supertypeRoots(String c, Map<String, Set<String>> memo, Set<String> visiting) {
            final Set<String> known = memo.get(c);
            if (known != null) {
                return known;
            }
            if (missing.contains(c)) {
                return Set.of(c);
            }
            final ClassInfo info = classes.get(c);
            if (info == null || !visiting.add(c)) {
                return Set.of();
            }
            Set<String> roots = Set.of();
            final List<String> supertypes = new ArrayList<>(info.interfaces());
            if (info.superclass() != null) {
                supertypes.add(info.superclass());
            }
            for (String s : supertypes) {
                final Set<String> r = supertypeRoots(s, memo, visiting);
                if (!r.isEmpty()) {
                    roots = union(roots, r);
                }
            }
            memo.put(c, roots);
            return roots;
        }

        /** Walks a class's methods; returns the classes to walk again for what became dead. */
        private Set<String> walk(String c) {
            final byte[] bytes = read(c);
            if (bytes == null) {
                return Set.of();
            }
            final ClassModel cm;
            try {
                cm = ClassFile.of().parse(bytes);
            } catch (RuntimeException e) {
                return Set.of();
            }
            walked++;
            final Set<String> newlyNever = new LinkedHashSet<>();
            boolean anyConstructor = false;
            boolean everyConstructorNever = true;
            Set<String> constructorRoots = Set.of();
            Set<String> initializerRoots = null;
            for (MethodModel mm : cm.methods()) {
                final String name = mm.methodName().stringValue();
                final String key = c + "." + name + mm.methodType().stringValue();
                final CodeModel code = mm.code().orElse(null);
                if (code == null) {
                    if (name.equals("<init>")) {
                        anyConstructor = true;
                        everyConstructorNever = false;
                    }
                    continue;
                }
                final Walk w = walk(code);
                if (w.unreachable.isEmpty()) {
                    gaps.remove(key);
                } else {
                    gaps.put(key, new Gaps(Set.copyOf(w.unreachable), Set.copyOf(w.reachable), binaryNames(w.roots)));
                }
                final boolean returns = w.returns;
                if (!returns && !never.containsKey(key) && !w.roots.isEmpty()) {
                    never.put(key, w.roots);
                    newlyNever.add(key);
                }
                if (name.equals("<init>")) {
                    anyConstructor = true;
                    if (never.containsKey(key)) {
                        constructorRoots = union(constructorRoots, never.get(key));
                    } else {
                        everyConstructorNever = false;
                    }
                } else if (name.equals("<clinit>") && never.containsKey(key)) {
                    initializerRoots = never.get(key);
                }
            }
            final Set<String> next = new LinkedHashSet<>();
            if (initializerRoots != null) {
                markDead(c, initializerRoots, next);
            } else if (anyConstructor && everyConstructorNever) {
                // no instances: its instance methods never run
                noInstances.add(c);
                final List<String> roots = binaryNames(constructorRoots);
                for (MethodModel mm : cm.methods()) {
                    final String name = mm.methodName().stringValue();
                    if (!mm.flags().has(AccessFlag.STATIC) && !name.startsWith("<")) {
                        methods.put(c + "." + name + mm.methodType().stringValue(), roots);
                    }
                }
            }
            for (String k : newlyNever) {
                next.addAll(callers(k));
            }
            next.remove(c);
            return next;
        }

        /** Marks a class unusable, with its subclasses; adds the classes calling their methods to walk. */
        private void markDead(String c, Set<String> roots, Set<String> next) {
            if (dead.containsKey(c)) {
                return;
            }
            dead.put(c, roots);
            final ClassInfo info = classes.get(c);
            if (info != null) {
                for (String m : info.methods()) {
                    next.addAll(callers(c + "." + m));
                }
            }
            for (String s : subclasses().getOrDefault(c, List.of())) {
                markDead(s, roots, next);
            }
        }

        /** Direct subtypes by supertype, made when first needed: a static initializer that never returns is rare. */
        private Map<String, List<String>> subclasses() {
            if (subclasses == null) {
                subclasses = new HashMap<>();
                for (String c : analyzed) {
                    final ClassInfo info = classes.get(c);
                    if (info == null) {
                        continue;
                    }
                    if (info.superclass() != null) {
                        subclasses.computeIfAbsent(info.superclass(), k -> new ArrayList<>()).add(c);
                    }
                    for (String i : info.interfaces()) {
                        subclasses.computeIfAbsent(i, k -> new ArrayList<>()).add(c);
                    }
                }
            }
            return subclasses;
        }

        /** What one method's walk found. */
        private static final class Walk {
            final Set<String> unreachable = new HashSet<>();
            final Set<String> reachable = new HashSet<>();
            Set<String> roots = Set.of();
            boolean returns;
        }

        /** The instructions control reaches from a method's entry, with resolving references to dead classes as dead ends. */
        private Walk walk(CodeModel code) {
            final List<CodeElement> elements = code.elementList();
            final int n = elements.size();
            final Map<Label, Integer> labels = new HashMap<>();
            final int[] lines = new int[n];
            int line = 0;
            for (int i = 0; i < n; i++) {
                final CodeElement el = elements.get(i);
                if (el instanceof LabelTarget lt) {
                    labels.put(lt.label(), i);
                } else if (el instanceof LineNumber ln) {
                    line = ln.line();
                }
                lines[i] = line;
            }
            // try start, end, handler, whether it catches linkage errors
            final List<int[]> handlers = new ArrayList<>();
            for (CodeElement el : elements) {
                if (el instanceof ExceptionCatch ec) {
                    final boolean linkage = ec.catchType().map(t -> LINKAGE_CATCHES.contains(t.asInternalName())).orElse(true);
                    handlers.add(new int[] { labels.get(ec.tryStart()), labels.get(ec.tryEnd()), labels.get(ec.handler()),
                            linkage ? 1 : 0 });
                }
            }
            final Walk w = new Walk();
            final BitSet reached = new BitSet(n);
            final Deque<Integer> work = new ArrayDeque<>();
            work.push(0);
            while (!work.isEmpty()) {
                int i = work.pop();
                while (i < n && !reached.get(i)) {
                    reached.set(i);
                    final CodeElement el = elements.get(i);
                    final Set<String> stop = deadEnd(el);
                    for (int[] h : handlers) {
                        if (i >= h[0] && i < h[1] && (stop == null || h[3] == 1)) {
                            work.push(h[2]);
                        }
                    }
                    if (stop != null) {
                        w.roots = union(w.roots, stop);
                        break;
                    }
                    if (el instanceof BranchInstruction bi) {
                        work.push(labels.get(bi.target()));
                        if (bi.opcode() == Opcode.GOTO || bi.opcode() == Opcode.GOTO_W) {
                            break;
                        }
                    } else if (el instanceof LookupSwitchInstruction ls) {
                        work.push(labels.get(ls.defaultTarget()));
                        ls.cases().forEach(sc -> work.push(labels.get(sc.target())));
                        break;
                    } else if (el instanceof TableSwitchInstruction ts) {
                        work.push(labels.get(ts.defaultTarget()));
                        for (SwitchCase sc : ts.cases()) {
                            work.push(labels.get(sc.target()));
                        }
                        break;
                    } else if (el instanceof ReturnInstruction) {
                        w.returns = true;
                        break;
                    } else if (el instanceof ThrowInstruction) {
                        break;
                    } else if (el instanceof DiscontinuedInstruction d) {
                        // jsr and ret, from before Java 6: everything may run
                        reached.set(0, n);
                        w.returns = true;
                        break;
                    }
                    i++;
                }
            }
            for (int i = 0; i < n; i++) {
                if (elements.get(i) instanceof InvokeInstruction ii) {
                    final String key = lines[i] + ":" + ii.owner().asInternalName() + "." + ii.name().stringValue()
                            + ii.type().stringValue();
                    (reached.get(i) ? w.reachable : w.unreachable).add(key);
                }
            }
            return w;
        }

        /** The missing classes an instruction can't run without, or {@code null} if it may complete. */
        private Set<String> deadEnd(CodeElement el) {
            if (el instanceof NewObjectInstruction ni) {
                return dead(ni.className());
            } else if (el instanceof NewReferenceArrayInstruction na) {
                return dead(na.componentType());
            } else if (el instanceof NewMultiArrayInstruction nm) {
                return dead(nm.arrayType());
            } else if (el instanceof FieldInstruction fi) {
                return dead(fi.owner());
            } else if (el instanceof InvokeInstruction ii) {
                final Set<String> d = dead(ii.owner());
                if (d != null || never.isEmpty()
                        || (ii.opcode() != Opcode.INVOKESTATIC && ii.opcode() != Opcode.INVOKESPECIAL)) {
                    return d;
                }
                return never.get(
                        classes.declaring(
                                ii.owner().asInternalName() + "." + ii.name().stringValue() + ii.type().stringValue()));
            } else if (el instanceof ConstantInstruction ci && ci.constantValue() instanceof ClassDesc cd) {
                final String d = cd.descriptorString();
                return d.startsWith("L") || d.startsWith("[") ? dead(element(d)) : null;
            }
            return null;
        }

        private Set<String> dead(ClassEntry e) {
            final String name = e.asInternalName();
            return dead(name.startsWith("[") ? element(name) : name);
        }

        private Set<String> dead(String internalName) {
            return internalName == null ? null : dead.get(internalName);
        }

        /** The class of an array's elements, or of a class descriptor; {@code null} for primitives. */
        private static String element(String descriptor) {
            int i = 0;
            while (i < descriptor.length() && descriptor.charAt(i) == '[') {
                i++;
            }
            if (i < descriptor.length() && descriptor.charAt(i) == 'L') {
                return descriptor.substring(i + 1, descriptor.length() - 1);
            }
            return i == 0 ? descriptor : null;
        }
    }

    private static Set<String> union(Set<String> a, Set<String> b) {
        if (a.isEmpty() || a.containsAll(b)) {
            return b.containsAll(a) ? b : a.isEmpty() ? b : a;
        }
        final Set<String> u = new TreeSet<>(a);
        u.addAll(b);
        return Set.copyOf(u);
    }

    private static List<String> binaryNames(Set<String> internalNames) {
        final Set<String> sorted = new TreeSet<>();
        internalNames.forEach(n -> sorted.add(n.replace('/', '.')));
        return List.copyOf(sorted);
    }

    /**
     * The missing classes a whole method can't run without: the methods of a class that can't be
     * used, and the instance methods of a class without instances.
     *
     * @param methodKey {@code owner.name+descriptor}, internal names
     * @return the missing classes, binary names, sorted; {@code null} if the method may run
     */
    public List<String> stops(String methodKey) {
        if (unusable.isEmpty() && methods.isEmpty()) {
            return null;
        }
        final List<String> u = unusable.get(methodKey.substring(0, methodKey.indexOf('.')));
        return u != null ? u : methods.get(methodKey);
    }

    /**
     * The missing classes a call can't run without: its whole method's, or those control can't
     * reach it without, from every instruction on its line invoking the method.
     *
     * @param methodKey the calling method, {@code owner.name+descriptor}, internal names
     * @param line the call's line
     * @param invokedKey the invoked method as the call names it, {@code owner.name+descriptor}
     * @return the missing classes, binary names, sorted; {@code null} if the call may run
     */
    public List<String> stops(String methodKey, int line, String invokedKey) {
        final List<String> whole = stops(methodKey);
        if (whole != null || gaps.isEmpty()) {
            return whole;
        }
        final Gaps g = gaps.get(methodKey);
        if (g == null) {
            return null;
        }
        final String key = line + ":" + invokedKey;
        return g.unreachable().contains(key) && !g.reachable().contains(key) ? g.missing() : null;
    }

    /**
     * The missing classes the code at a location can't run without: its method's, and those of the
     * call there if it is one.
     *
     * @param location the location
     * @return the missing classes, binary names, sorted; {@code null} if the code may run
     */
    public List<String> stops(CodeLocation location) {
        if (!any()) {
            return null;
        }
        final String method = key(location.method());
        final MethodId invoked = location.invokedMethod();
        return invoked == null ? stops(method) : stops(method, location.line(), key(invoked));
    }

    /**
     * Whether a class may have instances.
     *
     * @param internalName the class's internal name
     * @return {@code false} if it can't be used, or none of its constructors returns
     */
    public boolean instantiable(String internalName) {
        return !noInstances.contains(internalName) && !unusable.containsKey(internalName);
    }

    /**
     * The missing classes: referenced by analyzed classes, in neither the analyzed artifacts nor
     * the JDK.
     *
     * @return their binary names, sorted
     */
    public Set<String> missing() {
        return missing;
    }

    /**
     * Whether any code is known not to run.
     *
     * @return {@code true} if some class can't be used, or some method or call can't run
     */
    public boolean any() {
        return !unusable.isEmpty() || !methods.isEmpty() || !gaps.isEmpty();
    }
}
