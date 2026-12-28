package io.github.aloubyansky.cryptid.bytecode;

import java.lang.constant.ClassDesc;
import java.lang.constant.MethodTypeDesc;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import io.github.aloubyansky.cryptid.program.CalledMethod;
import io.github.aloubyansky.cryptid.program.JarModels;
import io.github.aloubyansky.cryptid.program.MapContracts;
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

/**
 * Intraprocedural abstract bytecode interpreter over {@link AVal}s.
 *
 * <p>
 * Stateless: each {@link #interpret} call runs a single method's worklist fixpoint against the
 * supplied {@link MethodEnv}, producing its {@link CallSite}s and returned {@link AVal}. Both
 * normal fixpoint rounds and constant-bound specializations run through this class, differing only
 * in their {@link MethodEnv} and optional {@code bound} parameter constants.
 */
final class MethodInterpreter {

    /**
     * A method's call sites and returned value, from one interpretation.
     *
     * @param calls the call sites, in bytecode order
     * @param returned the merged value returned across normal return paths
     */
    record Interpretation(List<CallSite> calls, AVal returned) {
    }

    /** A synthetic {@code $SwitchMap$} array an enum's {@code switch} looks its case up in, read only in specializations. */
    private record SwitchMap(String owner, String name) {
    }

    private MethodInterpreter() {
    }

    /**
     * Interprets a method against {@code env}, binding parameters to {@code bound} where non-null.
     *
     * @param env the interprocedural environment (fixpoint or read-only specializing)
     * @param method the method key, {@code owner.name+descriptor}
     * @param source the class's source file, with its package path
     * @param mm the method model
     * @param code the method's code model
     * @param bound optional constant bindings by parameter index, or {@code null}
     * @return the method's call sites and returned value
     */
    static Interpretation interpret(MethodEnv env, String method, String source, MethodModel mm, CodeModel code,
            Object[] bound) {
        final List<CodeElement> elements = code.elementList();
        final int elementCount = elements.size();
        // an enum's initializer creates its constants: objects that are all they are
        final int dot = method.indexOf('.');
        final String enumClass = method.startsWith("<clinit>", dot + 1)
                && mm.parent().map(c -> c.flags().has(AccessFlag.ENUM)).orElse(false) ? method.substring(0, dot) : null;
        final Map<Label, Integer> labels = new HashMap<>();
        final List<int[]> handlers = new ArrayList<>();
        final int[] lines = new int[elementCount];
        int line = 0;
        for (int i = 0; i < elementCount; i++) {
            final CodeElement el = elements.get(i);
            if (el instanceof LabelTarget lt) {
                labels.put(lt.label(), i);
            } else if (el instanceof LineNumber ln) {
                line = ln.line();
            }
            lines[i] = line;
        }
        for (int i = 0; i < elementCount; i++) {
            if (elements.get(i) instanceof ExceptionCatch ec) {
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
            entry.store(slot,
                    bound != null && p < bound.length && bound[p] != null ? boundValue(env, bound[p]) : AVal.param(p));
            slot += size;
        }

        final Heap heap = env.heap();
        final boolean specializing = env.isSpecializing();
        // where the sides of branches on parameters meet; once they're known, a pass that merged
        // before is repeated, at most twice
        final Selection sel = new Selection(elements, labels);
        final Worklist work = new Worklist(Math.max(1, elementCount));
        Map<Integer, CallSite> calls;
        AVal returned;
        // whether some return gives nothing yet, and some gives a value
        boolean returnsPending;
        boolean returnsValue;
        for (int pass = 0;; pass++) {
            final State[] states = new State[elementCount];
            states[0] = entry;
            sel.start(states);
            work.reset();
            work.add(0);
            calls = new LinkedHashMap<>();
            // merged into by every return, from nothing yet
            returned = AVal.NONE;
            returnsPending = false;
            returnsValue = false;
            final Map<Integer, Integer> newSites = new HashMap<>();

            while (!work.isEmpty()) {
                final int start = work.poll();
                final State s = states[start].copy();
                for (int i = start; i < elementCount; i++) {
                    final CodeElement el = elements.get(i);
                    if (i != start && el instanceof LabelTarget) {
                        flow(sel, states, work, i, s);
                        break;
                    }
                    for (int hIdx = 0; hIdx < handlers.size(); hIdx++) {
                        final int[] h = handlers.get(hIdx);
                        if (i >= h[0] && i < h[1]) {
                            final State hs = new State(s.locals.clone(), s.left);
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
                                ci.opcode() == Opcode.ACONST_NULL ? "null literal" : "constant", method, lines[i])) : c,
                                ci.typeKind().slotSize());
                    } else if (el instanceof OperatorInstruction oi) {
                        operator(s, oi, method, lines[i]);
                    } else if (el instanceof ConvertInstruction ci) {
                        s.push(AVal.computed(List.of(s.pop()),
                                AVal.Unknown.of(AVal.Cause.COMPUTED, "conversion", method, lines[i])), ci.toType().slotSize());
                    } else if (el instanceof StackInstruction si) {
                        stack(s, si.opcode());
                    } else if (el instanceof FieldInstruction fi) {
                        field(env, s, fi, method, i, lines[i]);
                    } else if (el instanceof InvokeInstruction ii) {
                        invoke(env, s, ii, method, source, i, lines[i], calls, newSites);
                        final String name = className(previousInstruction(elements, i), ii);
                        if (name != null) {
                            s.pop();
                            s.push(AVal.constant(name));
                        }
                    } else if (el instanceof InvokeDynamicInstruction id) {
                        invokeDynamic(env, s, id, method, source, i, lines[i], calls);
                    } else if (el instanceof NewObjectInstruction n) {
                        final int id = env.siteId(method, i);
                        newSites.put(id, i);
                        final String allocType = n.className().asInternalName();
                        heap.allocation(id, allocType);
                        s.push(AVal.allocated(id, allocType.equals(enumClass) ? null
                                : AVal.Unknown.of(AVal.Cause.OBJECT, "new " + allocType, method, lines[i])));
                    } else if (el instanceof NewPrimitiveArrayInstruction n) {
                        s.pop();
                        s.push(newArray(env, method, i, lines[i], "[" + n.typeKind().upperBound().descriptorString(), 1));
                    } else if (el instanceof NewReferenceArrayInstruction n) {
                        s.pop();
                        s.push(newArray(env, method, i, lines[i], "[" + n.componentType().asSymbol().descriptorString(), 1));
                    } else if (el instanceof NewMultiArrayInstruction n) {
                        for (int d = 0; d < n.dimensions(); d++) {
                            s.pop();
                        }
                        s.push(newArray(env, method, i, lines[i], n.arrayType().asSymbol().descriptorString(),
                                n.dimensions()));
                    } else if (el instanceof ArrayLoadInstruction al) {
                        final AVal switched = specializing ? switchCase(env, s) : null;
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
                        final Boolean taken = specializing ? decided(bi.opcode(), s) : null;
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
                            i = elementCount;
                        }
                    } else if (el instanceof LookupSwitchInstruction ls) {
                        switchOn(specializing, s, i, ls.defaultTarget(), ls.cases(), sel, states, work, labels);
                        i = elementCount;
                    } else if (el instanceof TableSwitchInstruction ts) {
                        switchOn(specializing, s, i, ts.defaultTarget(), ts.cases(), sel, states, work, labels);
                        i = elementCount;
                    } else if (el instanceof ReturnInstruction r) {
                        final AVal top = s.sp == 0 ? AVal.UNKNOWN : s.stack[s.sp - 1];
                        if (r.opcode() != Opcode.RETURN) {
                            if (top == AVal.PENDING) {
                                returnsPending = true;
                            } else {
                                returnsValue = true;
                            }
                        }
                        if (r.opcode() == Opcode.ARETURN && s.sp > 0) {
                            // returns on the sides of a branch on parameters meet at the exit
                            returned = sel.returned(returned, top);
                            heap.leave(top, false, s.left);
                        } else if (r.opcode() != Opcode.RETURN) {
                            // a primitive's value isn't summarized, the parameters it's computed from are
                            returned = returned.merge(AVal.computed(List.of(top),
                                    AVal.Unknown.of(AVal.Cause.LIMIT, "primitive", method, lines[i])));
                        }
                        i = elementCount;
                    } else if (el instanceof ThrowInstruction || el instanceof DiscontinuedInstruction) {
                        i = elementCount;
                    }
                }
            }
            if (!sel.takeGrewLate() || pass == 2) {
                break;
            }
        }
        if (env.orderOf() != null) {
            MethodCfg.followedBy(elements, labels, handlers, calls, env.orderOf());
        }
        if (env.recordGuards()) {
            MethodCfg.guards(elements, labels, handlers, calls);
        }
        // only nothing yet returned: nothing yet, not a value that's none, e.g. of a method that always throws
        return new Interpretation(new ArrayList<>(calls.values()), returnsPending && !returnsValue ? AVal.PENDING : returned);
    }

    /**
     * A primitive FIFO worklist of element indices in {@code [0, capacity)}, deduplicating queued
     * entries via a {@link BitSet} to avoid boxing and redundant re-queueing.
     */
    private static final class Worklist {
        private final int[] ring;
        private final BitSet queued;
        private int head;
        private int tail;
        private int size;

        Worklist(int capacity) {
            this.ring = new int[capacity];
            this.queued = new BitSet(capacity);
        }

        void reset() {
            head = 0;
            tail = 0;
            size = 0;
            queued.clear();
        }

        boolean isEmpty() {
            return size == 0;
        }

        void add(int index) {
            if (!queued.get(index)) {
                queued.set(index);
                ring[tail] = index;
                tail++;
                if (tail == ring.length) {
                    tail = 0;
                }
                size++;
            }
        }

        int poll() {
            final int v = ring[head];
            head++;
            if (head == ring.length) {
                head = 0;
            }
            size--;
            queued.clear(v);
            return v;
        }
    }

    /**
     * The interpreter's frame: local variable slots and a primitive-backed operand stack keeping
     * per-slot width ({@code long}/{@code double}) without boxing.
     */
    private static final class State {
        private static final int INITIAL_STACK = 8;

        AVal[] locals;
        AVal[] stack;
        boolean[] wide;
        int sp;
        /** Arrays created by the method that left it on the paths here, see {@link Heap#leave}; shared, replaced on change. */
        Set<Integer> left = Set.of();

        State(int localCount) {
            locals = new AVal[localCount];
            Arrays.fill(locals, AVal.UNKNOWN);
            stack = new AVal[INITIAL_STACK];
            wide = new boolean[INITIAL_STACK];
        }

        State(AVal[] locals, Set<Integer> left) {
            this.locals = locals;
            this.left = left;
            this.stack = new AVal[4];
            this.wide = new boolean[4];
        }

        private State(AVal[] locals, AVal[] stack, boolean[] wide, int sp, Set<Integer> left) {
            this.locals = locals;
            this.stack = stack;
            this.wide = wide;
            this.sp = sp;
            this.left = left;
        }

        State copy() {
            final int cap = Math.max(INITIAL_STACK, sp);
            return new State(locals.clone(), Arrays.copyOf(stack, cap), Arrays.copyOf(wide, cap), sp, left);
        }

        /**
         * Merges an arriving state into this one at {@code at}.
         *
         * @return {@code true} if any local, stack slot, width or leaked-array set changed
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
            final int common = Math.min(sp, o.sp);
            for (int i = 0; i < common; i++) {
                final AVal m = sel.meet(stack[i], o.stack[i], at);
                changed |= m != stack[i];
                stack[i] = m;
                if (o.wide[i] && !wide[i]) {
                    wide[i] = true;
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
            if (sp == stack.length) {
                final int next = stack.length * 2;
                stack = Arrays.copyOf(stack, next);
                wide = Arrays.copyOf(wide, next);
            }
            stack[sp] = v;
            wide[sp] = twoSlots;
            sp++;
        }

        AVal pop() {
            if (sp == 0) {
                return AVal.UNKNOWN;
            }
            final AVal v = stack[--sp];
            stack[sp] = null;
            return v;
        }

        /** Whether the top entry takes two slots. */
        boolean topWide() {
            return sp > 0 && wide[sp - 1];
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

    private static void flow(Selection sel, State[] states, Worklist work, Integer target, State s) {
        if (target == null) {
            return;
        }
        final int t = target;
        if (states[t] == null) {
            states[t] = s.copy();
            work.add(t);
        } else if (states[t].merge(s, sel, t)) {
            work.add(t);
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

        void start(State[] states) {
            this.states = states;
            returnsSeen = false;
        }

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
                grewLate |= join == elements.size() ? returnsSeen : states[join] != null;
            }
        }

        long at(int index) {
            if (branches == null) {
                return 0;
            }
            if (ipdom == null) {
                ipdom = PostDominators.immediate(elements, labels);
                meeting = new HashMap<>();
                branches.forEach(this::meetAt);
                grewLate = metBeforeBranches && grewLate;
            }
            return meeting.getOrDefault(index, 0L);
        }

        boolean takeGrewLate() {
            final boolean g = grewLate;
            grewLate = false;
            return g;
        }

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

        AVal returned(AVal met, AVal arriving) {
            final AVal merged = meet(met, arriving, elements.size());
            returnsSeen = true;
            return merged;
        }
    }

    private static CodeElement previousInstruction(List<CodeElement> elements, int i) {
        final int j = MethodCfg.previousInstructionIndex(elements, i);
        return j < 0 ? null : elements.get(j);
    }

    /**
     * Folds {@code X.class.getName()} and {@code getSimpleName()}: the call right after the class
     * literal is loaded, as in {@code PREFIX = Blowfish.class.getName()}.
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
        final AVal first = s.pop();
        final List<AVal> operands = switch (oi.opcode()) {
            case INEG, LNEG, FNEG, DNEG, ARRAYLENGTH -> List.of(first);
            default -> List.of(first, s.pop());
        };
        final AVal result = AVal.computed(operands,
                AVal.Unknown.of(AVal.Cause.COMPUTED, oi.opcode().name().toLowerCase(Locale.ROOT), method, line));
        switch (oi.opcode()) {
            case LCMP, FCMPL, FCMPG, DCMPL, DCMPG, ARRAYLENGTH -> s.push(result);
            default -> s.push(result, oi.typeKind().slotSize());
        }
    }

    private static boolean namedByField(MethodEnv env, FieldInstruction fi) {
        final String owner = fi.owner().asInternalName();
        if (env.models().hasClass(owner)) {
            return false;
        }
        final ClassDesc type = fi.typeSymbol();
        final boolean text = type.isPrimitive() || type.descriptorString().equals("Ljava/lang/String;");
        return !text || !env.externalReturns().inOtherArtifact(owner);
    }

    /** A static field the value is named by, with the object it holds if another analyzed artifact creates it. */
    private static AVal namedField(MethodEnv env, StaticField field, String key) {
        final AVal.Passed held = env.externalReturns().inOtherArtifact(field.owner()) ? env.externalField(key) : null;
        if (held == ExternalReturns.PENDING) {
            return AVal.PENDING;
        }
        return held == null ? AVal.constant(field)
                : new AVal(Set.of(field), AVal.Completeness.EXACT, 0, Set.of(), AVal.of(held).objects(), 0);
    }

    private static void field(MethodEnv env, State s, FieldInstruction fi, String method, int index, int line) {
        final String owner = fi.owner().asInternalName();
        final String fieldName = fi.name().stringValue();
        final String key = owner + "." + fieldName;
        final int size = TypeKind.from(fi.typeSymbol()).slotSize();
        final JarModels models = env.models();
        final Heap heap = env.heap();
        switch (fi.opcode()) {
            case GETSTATIC -> {
                final AVal v = env.fieldValue(key);
                if (env.isSpecializing() && fieldName.startsWith("$SwitchMap$")
                        && fi.typeSymbol().descriptorString().equals("[I")) {
                    s.push(AVal.constant(new SwitchMap(owner, fieldName)));
                } else if (env.isSpecializing() && models.isEnumConstantField(key)) {
                    s.push(enumConstant(env, new StaticField(owner, fieldName)), size);
                } else if (v != null) {
                    s.push(v, size);
                } else if (namedByField(env, fi)) {
                    s.push(namedField(env, new StaticField(owner, fieldName), key), size);
                } else {
                    final AVal.Passed ext = !models.hasClass(owner) ? env.externalField(key) : null;
                    if (ext == ExternalReturns.PENDING) {
                        s.push(AVal.PENDING, size);
                    } else if (ext != null) {
                        s.push(AVal.of(ext).reportedAt(AVal.Cause.FIELD, key, method, line), size);
                    } else {
                        s.push(AVal.unknown(AVal.Unknown.of(AVal.Cause.FIELD, key, method, line)), size);
                    }
                }
            }
            case GETFIELD -> {
                final AVal receiver = s.pop();
                final AVal field = env.fieldValue(key);
                final AVal unknown = AVal.unknown(AVal.Unknown.of(AVal.Cause.FIELD, key, method, line));
                final AVal read = heap.read(field == null ? unknown : field, receiver, method, method + "#" + index, unknown);
                s.push(env.bindStored(read), size);
            }
            case PUTSTATIC -> {
                final AVal v = s.pop();
                s.left = heap.leave(v, models.isPrivateArrayField(key), s.left);
                env.putStatic(key, v, method);
            }
            default -> {
                final AVal v = s.pop();
                s.left = heap.leave(v, models.isPrivateArrayField(key), s.left);
                env.putField(key, v, method);
                s.pop();
            }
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

    private static AVal newArray(MethodEnv env, String method, int index, int line, String type, int dimensions) {
        final int id = env.siteId(method, index);
        env.heap().arrayAllocation(id, type, dimensions, method);
        return AVal.allocated(id, AVal.Unknown.of(AVal.Cause.OBJECT, "new " + type, method, line));
    }

    private static AVal passedArray(Heap heap, AVal arg, String method, int line, Set<Integer> left) {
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
     * A value as stored into the heap (fields or arrays), where methods other than the storing one
     * read it: the storing method's parameters become its stored parameters, and the storing
     * method's receiver isn't kept, only objects created at sites.
     */
    static AVal asStored(AVal stored, String method) {
        if (stored.params() == 0 && stored.stored().isEmpty() && onlyCreated(stored)) {
            return stored;
        }
        final Set<AVal.StoredParam> params = new HashSet<>();
        for (int p = 0; p < AVal.MAX_PARAMS; p++) {
            if ((stored.params() & (1L << p)) != 0) {
                params.add(new AVal.StoredParam(method, p));
            }
        }
        final Set<AVal.StoredParam> kept = new HashSet<>();
        for (AVal.StoredParam p : stored.stored()) {
            kept.add(Heap.detached(p));
        }
        final Set<AVal.StoredParam> all = AVal.union(AVal.ordered(kept), params);
        final boolean dropped = all.size() < kept.size() + params.size();
        return new AVal(stored.consts(), dropped ? stored.completeness().max(AVal.Completeness.OPEN) : stored.completeness(),
                0, all, stored.createdObjects().objects(), 0,
                dropped ? AVal.causes(stored.causes(), Set.of(AVal.TOO_MANY_STORED)) : stored.causes());
    }

    private static AVal returnedBy(MethodEnv env, String key, AVal[] args, AVal receiver, String method, String at, int line) {
        final AVal returned = env.returnOf(key);
        if (returned == null) {
            return AVal.unknown(AVal.Unknown.of(AVal.Cause.LIMIT, "summary " + key, method, line));
        }
        return env.heap().onCall(returned, receiver, args, key, method, at).inCaller(args);
    }

    private static String dispatch(MethodEnv env, InvokeInstruction ii, AVal receiver) {
        if (ii.opcode() != Opcode.INVOKEVIRTUAL && ii.opcode() != Opcode.INVOKEINTERFACE) {
            return null;
        }
        final Set<String> types = env.heap().allocatedTypes(receiver);
        if (types == null) {
            return null;
        }
        final JarModels models = env.models();
        final String member = ii.name().stringValue() + ii.type().stringValue();
        String target = null;
        for (String type : types) {
            final String m = models.implementation(type, member);
            if (m == null || (target != null && !target.equals(m))) {
                return null;
            }
            target = m;
        }
        return target != null && (models.isDispatchable(target) || models.isExact(target)) ? target : null;
    }

    /**
     * Resolves a virtual or interface call on a receiver whose concrete allocated class(es) all
     * resolve to the same method in another analyzed artifact, or {@code null}.
     *
     * @param env the method environment
     * @param ii the invoke instruction
     * @param receiver the call's receiver value
     * @return the resolved target method {@code owner.name+descriptor} in another artifact, or {@code null}
     */
    private static String externalDispatch(MethodEnv env, InvokeInstruction ii, AVal receiver) {
        if (ii.opcode() != Opcode.INVOKEVIRTUAL && ii.opcode() != Opcode.INVOKEINTERFACE) {
            return null;
        }
        final Set<String> types = env.heap().allocatedTypes(receiver);
        if (types == null) {
            return null;
        }
        final String member = ii.name().stringValue() + ii.type().stringValue();
        String target = null;
        for (String type : types) {
            final String m = env.externalReturns().dispatchTarget(type, member);
            if (m == null || (target != null && !target.equals(m))) {
                return null;
            }
            target = m;
        }
        return target;
    }

    private static JarModels.Overrides union(MethodEnv env, InvokeInstruction ii, AVal receiver, String callee) {
        if (ii.opcode() != Opcode.INVOKEVIRTUAL && ii.opcode() != Opcode.INVOKEINTERFACE) {
            return null;
        }
        final JarModels models = env.models();
        final JarModels.Overrides all = models.overrides(callee);
        if (all == null) {
            return null;
        }
        final Set<String> types = env.heap().allocatedTypes(receiver);
        if (types == null) {
            return all;
        }
        final String member = callee.substring(callee.lastIndexOf('.', callee.indexOf('(')) + 1);
        final Set<String> methods = new TreeSet<>();
        boolean complete = true;
        for (String type : types) {
            final String m = models.implementation(type, member);
            if (m != null && models.isLeaf(m)) {
                methods.add(m);
            } else {
                complete = false;
            }
        }
        return methods.isEmpty() ? null : new JarModels.Overrides(List.copyOf(methods), complete);
    }

    private static void invoke(MethodEnv env, State s, InvokeInstruction ii, String method, String source, int index, int line,
            Map<Integer, CallSite> calls, Map<Integer, Integer> newSites) {
        final MethodTypeDesc t = ii.typeSymbol();
        final AVal[] args = new AVal[t.parameterCount()];
        for (int p = args.length - 1; p >= 0; p--) {
            args[p] = s.pop();
        }
        final boolean isStatic = ii.opcode() == Opcode.INVOKESTATIC;
        final AVal receiver = isStatic ? AVal.UNKNOWN : s.pop();
        final String owner = ii.owner().asInternalName();
        final String name = ii.name().stringValue();
        final String desc = ii.type().stringValue();
        final Heap heap = env.heap();
        final JarModels models = env.models();

        final int id = env.siteId(method, index);
        final CallSite cs = calls.computeIfAbsent(index, k -> {
            final CallSite c = new CallSite(id, method, source, owner, name, desc, isStatic, line, args.length);
            c.index = index;
            Arrays.fill(c.args, AVal.NONE);
            if (!isStatic) {
                c.receiver = AVal.NONE;
            }
            return c;
        });
        cs.receiver = cs.receiver.merge(receiver);
        for (int p = 0; p < args.length; p++) {
            cs.args[p] = cs.args[p]
                    .merge(t.parameterType(p).isArray() ? passedArray(heap, args[p], method, line, s.left) : args[p]);
        }
        for (AVal arg : args) {
            s.left = heap.leave(arg, false, s.left);
        }

        final boolean isVoid = t.returnType().descriptorString().equals("V");
        AVal result = AVal.NONE;
        if (name.equals("<init>")) {
            for (AVal.Ref o : receiver.objects()) {
                if (o instanceof AVal.Alloc a && newSites.containsKey(a.site())) {
                    cs.created = a.site();
                }
            }
        } else if (!isVoid) {
            cs.created = id;
            final String callee = owner + "." + name + desc;
            final MapContracts.Method contract = JarModels.MAPS.match(owner, name, desc);
            final String target = models.isExact(callee) ? callee : dispatch(env, ii, receiver);
            final String extDispatched = target == null ? externalDispatch(env, ii, receiver) : null;
            final String externalTarget = extDispatched != null ? extDispatched : callee;
            final ExternalReturns.Summary external = target != null ? null
                    : extDispatched != null ? env.externalDispatched(extDispatched)
                            : !models.hasClass(owner) ? env.externalReturned(callee)
                                    : null;
            heap.callResult(id, target == null ? callee : target, target != null, cs.args);
            final String implemented = target != null ? target
                    : isStatic ? null : models.implementation(owner, name + desc);
            if (implemented != null && env.returnsReceiver(implemented)) {
                heap.receiverResult(id, cs.receiver);
            } else if (!isStatic && external != null && external != ExternalReturns.PENDING_SUMMARY
                    && external.returnsReceiver()) {
                heap.receiverResult(id, cs.receiver);
            }
            if (external != null && external != ExternalReturns.PENDING_SUMMARY) {
                heap.externalResultTypes(id, external.returnedTypes());
                heap.externalObjects(id, external.value().objects(), cs.args);
            }
            if (contract != null && contract.kind() == MapContracts.Kind.get && contract.key() < args.length) {
                heap.lookup(id, method, cs.receiver, cs.args[contract.key()]);
            } else if (contract != null && contract.value() != null && contract.value() < args.length) {
                heap.put(cs.receiver, cs.args[contract.key()], cs.args[contract.value()]);
            }
            AVal folded = stringResult(cs, receiver, args);
            if (folded == null && env.isSpecializing()) {
                folded = constantTest(env, cs, receiver, args);
            }
            final JarModels.Overrides union = folded == null && target == null && external == null
                    ? union(env, ii, receiver, callee)
                    : null;
            if (folded != null) {
                result = target == null ? folded
                        : folded.merge(returnedBy(env, target, args, receiver, method, method + "#" + index, line));
            } else if (target != null) {
                final AVal summary = env.returnOf(target);
                if (summary == AVal.PENDING) {
                    // its caller is interpreted again once its summary is made
                    result = AVal.PENDING;
                } else {
                    final AVal evaluated = summary != null && summary.selectors() != 0
                            ? env.evaluatedReturn(target, summary.selectors(), args)
                            : null;
                    result = (evaluated == null ? returnedBy(env, target, args, receiver, method, method + "#" + index, line)
                            : heap.onCall(evaluated, receiver, args, target, method, method + "#" + index).inCaller(args))
                            .withObject(new AVal.Result(id));
                    if (summary == null || summary.completeness() != AVal.Completeness.EXACT) {
                        result = result.selectedBy(argumentDependence(receiver, args));
                    }
                }
            } else if (external == ExternalReturns.PENDING_SUMMARY) {
                // its caller is interpreted again once its summary is made
                result = AVal.PENDING;
            } else if (external != null) {
                final AVal.Passed extVal = external.value();
                final AVal evaluated = extVal.selectors() != 0
                        ? env.evaluatedExternalReturn(externalTarget, extVal.selectors(), args)
                        : null;
                // before the arguments go in: only what's lost in the other artifact is reported here
                final AVal returned = (evaluated == null ? AVal.of(extVal) : evaluated)
                        .reportedAt(AVal.Cause.CALL, ii.owner().asInternalName() + "." + ii.name().stringValue(), method, line);
                result = heap.onCall(returned, receiver, args, externalTarget, method, method + "#" + index).inCaller(args)
                        .withObject(new AVal.Result(id));
                if (extVal.completeness() != AVal.Completeness.EXACT) {
                    result = result.selectedBy(argumentDependence(receiver, args));
                }
            } else if (union != null) {
                AVal merged = union.complete() ? AVal.NONE
                        : AVal.unknown(AVal.Unknown.of(AVal.Cause.LIMIT, "overrides " + callee, method, line));
                boolean exact = union.complete();
                boolean pending = false;
                for (String m : union.methods()) {
                    final AVal summary = env.returnOf(m);
                    pending |= summary == AVal.PENDING;
                    exact &= summary != null && summary.completeness() == AVal.Completeness.EXACT;
                    merged = merged.merge(returnedBy(env, m, args, receiver, method, method + "#" + index, line));
                }
                // a target's summary not made yet: its caller is interpreted again once it is
                result = pending ? AVal.PENDING : merged.withObject(new AVal.Result(id));
                if (!exact && !pending) {
                    result = result.selectedBy(argumentDependence(receiver, args));
                }
            } else {
                final Set<AVal.Unknown> causes = opaqueCause(ii, contract, receiver, args, method, line);
                // computed from no value yet: its caller is interpreted again once that's made
                result = causes == null ? AVal.PENDING
                        : AVal.result(id, causes).selectedBy(argumentDependence(receiver, args));
            }
        }
        if (!isVoid) {
            s.push(env.bindStored(result), TypeKind.from(t.returnType()).slotSize());
        }
    }

    /** Why a call's result isn't known, or {@code null} if it's computed from no value yet ({@link AVal#PENDING}). */
    private static Set<AVal.Unknown> opaqueCause(InvokeInstruction ii, MapContracts.Method contract, AVal receiver, AVal[] args,
            String method, int line) {
        if (ii.opcode() != Opcode.INVOKESTATIC && receiver == AVal.PENDING) {
            // Must be here, before any cause is made for the call: a receiver with no value yet is
            // made later (dispatchedCallResolvedAcrossArtifacts), and a cause made now would stay
            // in the result after it's dispatched on what it's made as. One still pending when
            // the analysis settles comes from code that never returns, where no value is right
            // (receiverNeverReturningGivesNoValue), or from a method stopped at the cap before its
            // first summary, which gives no value here rather than an open one.
            return null;
        }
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
            for (AVal a : args) {
                operands.add(a);
            }
            final AVal computed = AVal.computed(operands, AVal.Unknown.of(AVal.Cause.COMPUTED, detail, method, line));
            return computed == AVal.PENDING ? null : computed.causes();
        }
        return Set.of(AVal.Unknown.of(AVal.Cause.CALL, detail, method, line));
    }

    private static AVal boundValue(MethodEnv env, Object constant) {
        return constant instanceof StaticField f ? enumConstant(env, f) : AVal.constant(constant);
    }

    private static AVal enumConstant(MethodEnv env, StaticField f) {
        final String key = f.owner() + "." + f.name();
        final AVal v = env.models().isEnumConstantField(key) ? env.fieldValue(key) : null;
        return new AVal(Set.of(f), AVal.Completeness.EXACT, 0, Set.of(), v == null ? Set.of() : v.objects(), 0);
    }

    private static AVal switchCase(MethodEnv env, State s) {
        final int n = s.sp;
        if (n < 2) {
            return null;
        }
        final Set<Object> array = Analyzer.exactConsts(s.stack[n - 2]);
        final Integer ordinal = intConst(s.stack[n - 1]);
        if (array == null || array.size() != 1 || !(array.iterator().next() instanceof SwitchMap map) || ordinal == null) {
            return null;
        }
        final Integer c = env.switchMapCase(map.owner(), map.name(), ordinal);
        // an ordinal the map doesn't list is the switch's default, 0
        return AVal.constant(c == null ? 0 : c);
    }

    private static Integer intConst(AVal v) {
        final Set<Object> c = Analyzer.exactConsts(v);
        return c != null && c.size() == 1 && c.iterator().next() instanceof Integer i ? i : null;
    }

    private static Boolean decided(Opcode op, State s) {
        final int n = s.sp;
        switch (op) {
            case IFEQ, IFNE, IFLT, IFGE, IFGT, IFLE -> {
                final Integer v = n < 1 ? null : intConst(s.stack[n - 1]);
                if (v == null) {
                    return null;
                }
                final int iv = v;
                return switch (op) {
                    case IFEQ -> iv == 0;
                    case IFNE -> iv != 0;
                    case IFLT -> iv < 0;
                    case IFGE -> iv >= 0;
                    case IFGT -> iv > 0;
                    default -> iv <= 0;
                };
            }
            case IF_ICMPEQ, IF_ICMPNE, IF_ICMPLT, IF_ICMPGE, IF_ICMPGT, IF_ICMPLE -> {
                final Integer a = n < 2 ? null : intConst(s.stack[n - 2]);
                final Integer b = n < 2 ? null : intConst(s.stack[n - 1]);
                if (a == null || b == null) {
                    return null;
                }
                final int ia = a;
                final int ib = b;
                return switch (op) {
                    case IF_ICMPEQ -> ia == ib;
                    case IF_ICMPNE -> ia != ib;
                    case IF_ICMPLT -> ia < ib;
                    case IF_ICMPGE -> ia >= ib;
                    case IF_ICMPGT -> ia > ib;
                    default -> ia <= ib;
                };
            }
            case IF_ACMPEQ, IF_ACMPNE -> {
                final Set<Object> a = n < 2 ? null : Analyzer.exactConsts(s.stack[n - 2]);
                final Set<Object> b = n < 2 ? null : Analyzer.exactConsts(s.stack[n - 1]);
                if (a == null || b == null || a.size() != 1 || b.size() != 1) {
                    return null;
                }
                return a.equals(b) == (op == Opcode.IF_ACMPEQ);
            }
            case IFNULL, IFNONNULL -> {
                return n < 1 || Analyzer.exactConsts(s.stack[n - 1]) == null ? null : op == Opcode.IFNONNULL;
            }
            default -> {
                return null;
            }
        }
    }

    private static void switchOn(boolean specializing, State s, int i, Label defaultTarget, List<SwitchCase> cases,
            Selection sel, State[] states, Worklist work, Map<Label, Integer> labels) {
        final Integer key = specializing && s.sp > 0 ? intConst(s.stack[s.sp - 1]) : null;
        sel.branch(i, s.pop().dependsOn());
        if (key != null) {
            final int k = key;
            Label target = defaultTarget;
            for (SwitchCase c : cases) {
                if (c.caseValue() == k) {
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

    private static AVal constantTest(MethodEnv env, CallSite cs, AVal receiver, AVal[] args) {
        if (!cs.isStatic && receiver != null) {
            final Set<Object> e = Analyzer.exactConsts(receiver);
            if (e != null && e.size() == 1 && e.iterator().next() instanceof StaticField f && args.length == 0) {
                if (cs.name.equals("ordinal") && cs.descriptor.equals("()I")) {
                    final Integer ordinal = env.enumOrdinals(f.owner()).get(f.name());
                    return ordinal == null ? null : AVal.constant(ordinal);
                }
                if (cs.name.equals("name") && cs.descriptor.equals("()Ljava/lang/String;")
                        && env.models().isEnumConstantField(f.owner() + "." + f.name())) {
                    return AVal.constant(f.name());
                }
            }
        }
        if (!cs.owner.equals("java/lang/String")) {
            return null;
        }
        final Set<Object> r = Analyzer.exactConsts(receiver);
        if (r == null || r.size() != 1 || !(r.iterator().next() instanceof String str)) {
            return null;
        }
        final Set<Object> a = args.length == 1 ? Analyzer.exactConsts(args[0]) : null;
        final Object arg = a != null && a.size() == 1 ? a.iterator().next() : null;
        return switch (cs.name) {
            case "hashCode" -> args.length == 0 ? AVal.constant(str.hashCode()) : null;
            case "isEmpty" -> args.length == 0 ? AVal.constant(str.isEmpty() ? 1 : 0) : null;
            case "equals" -> arg != null ? AVal.constant(str.equals(arg) ? 1 : 0) : null;
            case "equalsIgnoreCase" -> arg instanceof String o ? AVal.constant(str.equalsIgnoreCase(o) ? 1 : 0) : null;
            default -> null;
        };
    }

    private static long argumentDependence(AVal receiver, AVal[] args) {
        long from = receiver.dependsOn();
        for (AVal a : args) {
            from |= a.dependsOn();
        }
        return from;
    }

    /**
     * The constant a value is, if it's exactly that one: a string operation folds on it only then.
     * A value that's one constant or something nothing is known about isn't folded on the
     * constant, or the result would be exactly what the constant gives, dropping what else it may
     * be, e.g. {@code "otp-" + drainToString()} where the summary is {@code ""} or unknown.
     *
     * @param v the value
     * @return its constant, or {@code null} if it isn't exactly one
     */
    private static Object exactSingle(AVal v) {
        final Set<Object> consts = Analyzer.exactConsts(v);
        return consts != null && consts.size() == 1 && v.causes().isEmpty() ? consts.iterator().next() : null;
    }

    private static AVal stringResult(CallSite cs, AVal receiver, AVal[] args) {
        final String str = cs.owner.equals("java/lang/String") ? AVal.text(exactSingle(receiver)) : null;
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
        final Object single = args.length == 1 ? exactSingle(args[0]) : null;
        if (cs.owner.equals("java/lang/String") && cs.name.equals("valueOf") && single != null) {
            return AVal.constant(String.valueOf(single));
        }
        return null;
    }

    /**
     * A call site for a method reference, or {@code null} for lambdas and other dynamic calls.
     *
     * @param id the invokedynamic instruction
     * @param method the enclosing method
     * @param source its source file
     * @param site the id the call site gets
     * @param line the instruction's line
     * @return the call site, with unknown receiver and arguments, or {@code null}
     */
    private static CallSite methodReference(InvokeDynamicInstruction id, String method, String source, int site, int line) {
        final CalledMethod called = JarModels.referencedMethod(id, method);
        if (called == null) {
            return null;
        }
        final CallSite cs = new CallSite(site, method, source, called.owner(), called.name(), called.descriptor(),
                called.isStatic(), line, MethodTypeDesc.ofDescriptor(called.descriptor()).parameterCount());
        // passed by whatever calls the functional interface's method
        final AVal passed = AVal.unknown(AVal.Unknown.of(AVal.Cause.CALL,
                JarModels.stripDescriptor(id.typeSymbol().returnType().descriptorString()) + "." + id.name().stringValue(),
                method, line));
        Arrays.fill(cs.args, passed);
        if (!cs.isStatic) {
            cs.receiver = passed;
        }
        if (cs.name.equals("<init>") || !cs.descriptor.endsWith(")V")) {
            cs.created = site;
        }
        return cs;
    }

    private static void invokeDynamic(MethodEnv env, State s, InvokeDynamicInstruction id, String method, String source,
            int index, int line, Map<Integer, CallSite> calls) {
        final CallSite ref = methodReference(id, method, source, env.siteId(method, index), line);
        if (ref != null) {
            calls.putIfAbsent(index, ref);
        }
        final MethodTypeDesc t = id.typeSymbol();
        final AVal[] args = new AVal[t.parameterCount()];
        final Heap heap = env.heap();
        for (int p = args.length - 1; p >= 0; p--) {
            args[p] = s.pop();
            s.left = heap.leave(args[p], false, s.left);
        }
        if (t.returnType().descriptorString().equals("V")) {
            return;
        }
        AVal result = AVal
                .unknown(AVal.Unknown.of(AVal.Cause.OBJECT, "invokedynamic " + id.name().stringValue(), method, line));
        if (id.bootstrapMethod().methodName().equals("makeConcatWithConstants")
                && !id.bootstrapArgs().isEmpty()
                && id.bootstrapArgs().get(0) instanceof String recipe) {
            final StringBuilder sb = new StringBuilder(recipe.length() + 16);
            int arg = 0;
            int constant = 1;
            boolean ok = true;
            for (int r = 0; r < recipe.length(); r++) {
                final char ch = recipe.charAt(r);
                if (ch == '\u0001') {
                    final Object v = arg < args.length ? exactSingle(args[arg++]) : null;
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

    /** The instructions moving stack slots, by the JVM's rules for values taking one or two slots, without allocation. */
    private static void stack(State s, Opcode op) {
        switch (op) {
            case POP -> s.pop();
            case POP2 -> {
                final boolean w1 = s.topWide();
                s.pop();
                if (!w1) {
                    s.pop();
                }
            }
            case DUP -> {
                final boolean w = s.topWide();
                final AVal v = s.pop();
                s.push(v, w);
                s.push(v, w);
            }
            case DUP_X1 -> {
                final boolean w1 = s.topWide();
                final AVal v1 = s.pop();
                final boolean w2 = s.topWide();
                final AVal v2 = s.pop();
                s.push(v1, w1);
                s.push(v2, w2);
                s.push(v1, w1);
            }
            case DUP_X2 -> {
                final boolean w1 = s.topWide();
                final AVal v1 = s.pop();
                final boolean w2 = s.topWide();
                final AVal v2 = s.pop();
                if (w2) {
                    s.push(v1, w1);
                    s.push(v2, true);
                    s.push(v1, w1);
                } else {
                    final boolean w3 = s.topWide();
                    final AVal v3 = s.pop();
                    s.push(v1, w1);
                    s.push(v3, w3);
                    s.push(v2, false);
                    s.push(v1, w1);
                }
            }
            case DUP2 -> {
                final boolean w1 = s.topWide();
                final AVal v1 = s.pop();
                if (w1) {
                    s.push(v1, true);
                    s.push(v1, true);
                } else {
                    final boolean w2 = s.topWide();
                    final AVal v2 = s.pop();
                    s.push(v2, w2);
                    s.push(v1, false);
                    s.push(v2, w2);
                    s.push(v1, false);
                }
            }
            case DUP2_X1 -> {
                final boolean w1 = s.topWide();
                final AVal v1 = s.pop();
                if (w1) {
                    final boolean w2 = s.topWide();
                    final AVal v2 = s.pop();
                    s.push(v1, true);
                    s.push(v2, w2);
                    s.push(v1, true);
                } else {
                    final boolean w2 = s.topWide();
                    final AVal v2 = s.pop();
                    final boolean w3 = s.topWide();
                    final AVal v3 = s.pop();
                    s.push(v2, w2);
                    s.push(v1, false);
                    s.push(v3, w3);
                    s.push(v2, w2);
                    s.push(v1, false);
                }
            }
            case DUP2_X2 -> {
                final boolean w1 = s.topWide();
                final AVal v1 = s.pop();
                if (w1) {
                    final boolean w2 = s.topWide();
                    final AVal v2 = s.pop();
                    if (w2) {
                        s.push(v1, true);
                        s.push(v2, true);
                        s.push(v1, true);
                    } else {
                        final boolean w3 = s.topWide();
                        final AVal v3 = s.pop();
                        s.push(v1, true);
                        s.push(v3, w3);
                        s.push(v2, false);
                        s.push(v1, true);
                    }
                } else {
                    final boolean w2 = s.topWide();
                    final AVal v2 = s.pop();
                    final boolean w3 = s.topWide();
                    final AVal v3 = s.pop();
                    if (w3) {
                        s.push(v2, w2);
                        s.push(v1, false);
                        s.push(v3, true);
                        s.push(v2, w2);
                        s.push(v1, false);
                    } else {
                        final boolean w4 = s.topWide();
                        final AVal v4 = s.pop();
                        s.push(v2, w2);
                        s.push(v1, false);
                        s.push(v4, w4);
                        s.push(v3, false);
                        s.push(v2, w2);
                        s.push(v1, false);
                    }
                }
            }
            case SWAP -> {
                final boolean w1 = s.topWide();
                final AVal v1 = s.pop();
                final boolean w2 = s.topWide();
                final AVal v2 = s.pop();
                s.push(v1, w1);
                s.push(v2, w2);
            }
            default -> {
            }
        }
    }
}
