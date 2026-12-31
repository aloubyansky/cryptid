package io.github.aloubyansky.cryptid.bytecode;

import java.lang.constant.ClassDesc;
import java.lang.constant.MethodTypeDesc;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

import io.github.aloubyansky.cryptid.program.CalledMethod;
import io.github.aloubyansky.cryptid.program.JarModels;
import io.github.aloubyansky.cryptid.program.LambdaClass;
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
 * Each {@link #interpret} call makes one for a single method and runs its code over what's known
 * so far, {@link Reads}, until no frame changes. What the method does is its result, {@link
 * Interpretation}: it changes nothing else. With a caller's {@link MethodInput} the same is done, and
 * conditions on them decide which side runs. What the code does to values is in {@link Operations},
 * the locals and the stack in {@link Frame}, and which parameters select what meets after branches in
 * {@link MeetingPoints}.
 */
final class MethodInterpreter {

    /**
     * What one interpretation of a method gives. What it stores isn't applied: until whoever asked
     * for it does, the method reads its fields, arrays and maps as they were before.
     *
     * @param calls the call sites, in bytecode order
     * @param returned the merged value returned across normal return paths
     * @param stores what it stores, in the order first met
     * @param origins site -> the object it creates, or what the call there returns; the method itself
     *        sees them while it's interpreted
     * @param leaving the arrays leaving it to where code outside the analysis may write them, by
     *        allocation site: passed to a call, returned, or stored other than into a private field,
     *        whose readers, all in the same analysis, decide whether they leave
     * @param unknownOriginReads how many instructions read a field of objects of unknown origin
     * @param fieldsOf the objects given to it whose fields it reads that may hold several names or
     *        sizes, so that which objects these are may tell more
     */
    record Interpretation(List<CallSite> calls, AVal returned, Collection<Store> stores,
            Map<Integer, Origin> origins, Set<Integer> leaving, int unknownOriginReads,
            GivenOnes fieldsOf) {
    }

    /**
     * Some of the objects a method is given.
     *
     * @param self whether {@code this} is one
     * @param params the parameters that are, one bit each
     */
    record GivenOnes(boolean self, long params) {

        static final GivenOnes NONE = new GivenOnes(false, 0);

        GivenOnes or(GivenOnes other) {
            return new GivenOnes(self | other.self, params | other.params);
        }

        boolean none() {
            return !self && params == 0;
        }
    }

    /**
     * What's recorded of a method's calls besides what they're given, each a walk over its control flow.
     *
     * @param orderOf the calls whose order {@link CallSite#ordered} answers, or {@code null} for none
     * @param guards whether the guards of calls are, {@link CallSite#guards}
     */
    record Recorded(Predicate<CallSite> orderOf, boolean guards) {
        static final Recorded NOTHING = new Recorded(null, false);
    }

    /**
     * A synthetic {@code $SwitchMap$} array an enum's {@code switch} looks its case up in, read only with a caller's constants.
     */
    private record SwitchMap(String owner, String name) {
    }

    private final Reads reads;
    private final HeapView heap;
    private final JarModels models;
    /** The constants it's interpreted with, or {@code null}. */
    private final MethodInput given;
    /** The classes of the objects it's interpreted for, or {@code null}. */
    private final GivenObjects classes;
    /** The method, {@code owner.name+descriptor}, and its class's source file. */
    private final String method;
    private final String source;
    /** The enum whose initializer this is: it creates its constants, objects that are all they are; or {@code null}. */
    private final String enumClass;

    private final List<CodeElement> elements;
    private final Map<Label, Integer> labels = new HashMap<>();
    /** Per exception handler, the start and end of what it covers, and where it is. */
    private final List<int[]> handlers = new ArrayList<>();
    /** Per element, its source line. */
    private final int[] lines;

    private final MeetingPoints meeting;
    private final ElementQueue queue;
    /** Site -> what it creates or its call returns, as merged over the passes, too: what's known only grows. */
    private final Map<Integer, Origin> origins = new HashMap<>();

    /** What a pass over the code finds; made anew for each. */
    private Frame[] frames;
    private Map<Integer, CallSite> calls;
    /** The sites of the objects it created. */
    private Set<Integer> newSites;
    /** Per element, what it stores: as of the last time it ran, when its frame has all that reaches it. */
    private Map<Integer, Store> stores;
    private Set<Integer> leaving;
    /** Merged into by every return, from nothing yet. */
    private AVal returned;
    /** Whether some return gives nothing yet, and whether some gives a value. */
    private boolean returnsPending;
    private boolean returnsValue;
    /** The objects given whose fields that may differ by object were read. */
    private GivenOnes fieldsOf;

    private MethodInterpreter(Reads reads, String method, String source, MethodModel mm, CodeModel code, MethodInput given,
            GivenObjects classes) {
        this.reads = reads;
        this.classes = classes;
        this.heap = new HeapView(reads, origins, classes);
        this.models = reads.models();
        this.given = given;
        this.method = method;
        this.source = source;
        final int dot = method.indexOf('.');
        this.enumClass = method.startsWith("<clinit>", dot + 1)
                && mm.parent().map(c -> c.flags().has(AccessFlag.ENUM)).orElse(false) ? method.substring(0, dot) : null;
        this.elements = code.elementList();
        this.lines = new int[elements.size()];
        int line = 0;
        for (int i = 0; i < lines.length; i++) {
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
        this.meeting = new MeetingPoints(elements, labels);
        this.queue = new ElementQueue(Math.max(1, elements.size()));
    }

    /**
     * Interprets a method.
     *
     * @param reads what's known so far
     * @param method the method key, {@code owner.name+descriptor}
     * @param source the class's source file, with its package path
     * @param mm the method model
     * @param code the method's code model
     * @param given the constants a caller gives it, or {@code null} for what holds for all callers
     * @param classes the classes of the objects a caller gives it, or {@code null}, too
     * @param recorded what's recorded of its calls
     * @return what the method does, in its own terms
     */
    static Interpretation interpret(Reads reads, String method, String source, MethodModel mm, CodeModel code,
            MethodInput given, GivenObjects classes, Recorded recorded) {
        final MethodInterpreter in = new MethodInterpreter(reads, method, source, mm, code, given, classes);
        final Frame entry = in.entry(mm);
        in.pass(entry);
        // once it's known where the sides of branches on parameters meet, a pass that merged before
        // is repeated, at most twice
        for (int again = 0; again < 2 && in.meeting.needsAnotherPass(); again++) {
            in.pass(entry);
        }
        return in.result(recorded);
    }

    /** The frame a call starts with: the receiver and the parameters. */
    private Frame entry(MethodModel mm) {
        final Frame entry = new Frame(8);
        final MethodTypeDesc type = mm.methodTypeSymbol();
        int slot = mm.flags().has(AccessFlag.STATIC) ? 0 : 1;
        if (slot == 1) {
            entry.store(0, AVal.SELF);
        }
        for (int p = 0; p < type.parameterCount(); p++) {
            final Object constant = given == null ? null : given.param(p);
            entry.store(slot, constant == null ? AVal.param(p) : boundValue(constant));
            slot += TypeKind.from(type.parameterType(p)).slotSize();
        }
        return entry;
    }

    /** Runs the code from its entry until no frame changes. */
    private void pass(Frame entry) {
        frames = new Frame[elements.size()];
        frames[0] = entry;
        calls = new LinkedHashMap<>();
        newSites = new HashSet<>();
        stores = new LinkedHashMap<>();
        leaving = new HashSet<>();
        returned = AVal.NONE;
        returnsPending = false;
        returnsValue = false;
        fieldsOf = GivenOnes.NONE;
        meeting.start(frames);
        queue.reset();
        queue.add(0);
        while (!queue.isEmpty()) {
            final int start = queue.poll();
            final Frame frame = frames[start].copy();
            for (int i = start; i < elements.size(); i++) {
                if (i != start && elements.get(i) instanceof LabelTarget) {
                    flow(i, frame);
                    break;
                }
                flowToHandlers(i, frame);
                if (!step(frame, i)) {
                    break;
                }
            }
        }
    }

    private Interpretation result(Recorded recorded) {
        if (recorded.orderOf() != null) {
            MethodCfg.followedBy(elements, labels, handlers, calls, recorded.orderOf());
        }
        if (recorded.guards()) {
            MethodCfg.guards(elements, labels, handlers, calls);
        }
        // only nothing yet returned: nothing yet, not a value that's none, e.g. of a method that always throws
        return new Interpretation(new ArrayList<>(calls.values()), returnsPending && !returnsValue ? AVal.PENDING : returned,
                stores.values(), origins, leaving, heap.unknownOriginReads(), fieldsOf);
    }

    /** Notes the arrays a value may be as leaving the method. */
    private void leave(Frame frame, AVal value) {
        final Set<Integer> arrays = heap.arraysOf(value);
        leaving.addAll(arrays);
        frame.leave(arrays);
    }

    /** Merges a frame into the one at a target, which is run again if that changes it. */
    private void flow(Integer target, Frame frame) {
        if (target == null) {
            return;
        }
        final int t = target;
        if (frames[t] == null) {
            frames[t] = frame.copy();
            queue.add(t);
        } else if (frames[t].merge(frame, meeting, t)) {
            queue.add(t);
        }
    }

    private void flowToHandlers(int i, Frame frame) {
        for (int h = 0; h < handlers.size(); h++) {
            final int[] handler = handlers.get(h);
            if (i >= handler[0] && i < handler[1]) {
                flow(handler[2],
                        frame.atHandler(AVal.unknown(AVal.Unknown.of(AVal.Cause.OBJECT, "exception", method, lines[i]))));
            }
        }
    }

    /**
     * Runs one element on a frame.
     *
     * @param frame the frame, changed
     * @param i the element's index
     * @return whether the next element runs after it
     */
    private boolean step(Frame frame, int i) {
        final CodeElement el = elements.get(i);
        if (el instanceof LoadInstruction li) {
            frame.push(frame.load(li.slot()), li.typeKind().slotSize());
        } else if (el instanceof StoreInstruction si) {
            frame.store(si.slot(), frame.pop());
        } else if (el instanceof ConstantInstruction ci) {
            final AVal c = Operations.constant(ci.constantValue());
            frame.push(c == null ? AVal.unknown(AVal.Unknown.of(AVal.Cause.COMPUTED,
                    ci.opcode() == Opcode.ACONST_NULL ? AVal.Unknown.NULL : "constant", method, lines[i])) : c,
                    ci.typeKind().slotSize());
        } else if (el instanceof OperatorInstruction oi) {
            operator(frame, oi, i);
        } else if (el instanceof ConvertInstruction ci) {
            frame.push(Operations.conversion(frame.pop(), method, lines[i]), ci.toType().slotSize());
        } else if (el instanceof StackInstruction si) {
            frame.moveSlots(si.opcode());
        } else if (el instanceof FieldInstruction fi) {
            field(frame, fi, i);
        } else if (el instanceof InvokeInstruction ii) {
            invoke(frame, ii, i);
            final String name = className(previousInstruction(elements, i), ii);
            if (name != null) {
                frame.pop();
                frame.push(AVal.constant(name));
            }
        } else if (el instanceof InvokeDynamicInstruction id) {
            invokeDynamic(frame, id, i);
        } else if (el instanceof NewObjectInstruction n) {
            newObject(frame, n, i);
        } else if (el instanceof NewPrimitiveArrayInstruction n) {
            frame.pop();
            frame.push(newArray(i, "[" + n.typeKind().upperBound().descriptorString(), 1));
        } else if (el instanceof NewReferenceArrayInstruction n) {
            frame.pop();
            frame.push(newArray(i, "[" + n.componentType().asSymbol().descriptorString(), 1));
        } else if (el instanceof NewMultiArrayInstruction n) {
            for (int d = 0; d < n.dimensions(); d++) {
                frame.pop();
            }
            frame.push(newArray(i, n.arrayType().asSymbol().descriptorString(), n.dimensions()));
        } else if (el instanceof ArrayLoadInstruction al) {
            arrayLoad(frame, al, i);
        } else if (el instanceof ArrayStoreInstruction) {
            final AVal value = frame.pop();
            frame.pop();
            stores.put(i, new Store.ToArray(frame.pop(), value));
            leave(frame, value);
        } else if (el instanceof TypeCheckInstruction tc) {
            final AVal v = frame.pop();
            frame.push(tc.opcode() == Opcode.CHECKCAST ? v : Operations.instanceOf(v, method, lines[i]));
        } else if (el instanceof MonitorInstruction) {
            frame.pop();
        } else if (el instanceof BranchInstruction bi) {
            return branch(frame, bi, i);
        } else if (el instanceof LookupSwitchInstruction ls) {
            switchOn(frame, ls.defaultTarget(), ls.cases(), i);
            return false;
        } else if (el instanceof TableSwitchInstruction ts) {
            switchOn(frame, ts.defaultTarget(), ts.cases(), i);
            return false;
        } else if (el instanceof ReturnInstruction r) {
            returns(frame, r, i);
            return false;
        } else if (el instanceof ThrowInstruction || el instanceof DiscontinuedInstruction) {
            return false;
        }
        return true;
    }

    private void newObject(Frame frame, NewObjectInstruction n, int i) {
        final int id = reads.siteId(method, i);
        newSites.add(id);
        final String type = n.className().asInternalName();
        origins.put(id, new Origin.New(type));
        frame.push(AVal.allocated(id, type.equals(enumClass) ? null
                : AVal.Unknown.of(AVal.Cause.OBJECT, "new " + type, method, lines[i])));
    }

    private void arrayLoad(Frame frame, ArrayLoadInstruction al, int i) {
        final AVal switched = given != null ? switchCase(frame) : null;
        if (switched != null) {
            frame.pop();
            frame.pop();
            frame.push(switched);
            return;
        }
        final long index = frame.pop().dependsOn();
        // what the array's elements were given, any index, e.g. the algorithm in
        // for (String alg : new String[] {"RSA", "EC"}); an index computed from
        // parameters selects the element
        frame.push(heap
                .element(frame.pop(), method, frame.leftArrays(),
                        AVal.Unknown.of(AVal.Cause.ARRAY, "element", method, lines[i]))
                .selectedBy(index), al.typeKind().slotSize());
    }

    /** Follows a branch's sides; whether the next element is one of them. */
    private boolean branch(Frame frame, BranchInstruction bi, int i) {
        final Opcode op = bi.opcode();
        // interpreted with constants, a condition on them decides the side taken
        final Boolean taken = given != null ? Operations.taken(op, frame.peek(1), frame.peek(0)) : null;
        switch (op) {
            case GOTO, GOTO_W -> {
            }
            case IF_ICMPEQ, IF_ICMPNE, IF_ICMPLT, IF_ICMPGE, IF_ICMPGT, IF_ICMPLE, IF_ACMPEQ, IF_ACMPNE ->
                meeting.branchOn(i, frame.pop().dependsOn() | frame.pop().dependsOn());
            default -> meeting.branchOn(i, frame.pop().dependsOn());
        }
        if (taken == null || taken) {
            flow(labels.get(bi.target()), frame);
        }
        return op != Opcode.GOTO && op != Opcode.GOTO_W && !Boolean.TRUE.equals(taken);
    }

    private void returns(Frame frame, ReturnInstruction r, int i) {
        if (r.opcode() == Opcode.RETURN) {
            return;
        }
        final AVal top = frame.peek(0);
        if (top == AVal.PENDING) {
            returnsPending = true;
        } else {
            returnsValue = true;
        }
        if (r.opcode() == Opcode.ARETURN) {
            // returns on the sides of a branch on parameters meet at the exit
            returned = meeting.meetAtExit(returned, top);
            leave(frame, top);
        } else {
            // a primitive's value isn't summarized, the parameters it's computed from are
            returned = returned.merge(AVal.computed(List.of(top),
                    AVal.Unknown.of(AVal.Cause.LIMIT, "primitive", method, lines[i])));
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
        return Operations.className(cd.descriptorString(), ii.name().stringValue());
    }

    private void operator(Frame frame, OperatorInstruction oi, int index) {
        final AVal first = frame.pop();
        final List<AVal> operands = switch (oi.opcode()) {
            case INEG, LNEG, FNEG, DNEG, ARRAYLENGTH -> List.of(first);
            default -> List.of(first, frame.pop());
        };
        final AVal result = Operations.arithmetic(oi.opcode(), operands, method, lines[index]);
        switch (oi.opcode()) {
            case LCMP, FCMPL, FCMPG, DCMPL, DCMPG, ARRAYLENGTH -> frame.push(result);
            default -> frame.push(result, oi.typeKind().slotSize());
        }
    }

    private boolean namedByField(FieldInstruction fi, String owner) {
        if (models.hasClass(owner)) {
            return false;
        }
        final ClassDesc type = fi.typeSymbol();
        final boolean text = type.isPrimitive() || type.descriptorString().equals("Ljava/lang/String;");
        return !text || !reads.externalReturns().inOtherArtifact(owner);
    }

    /** A static field the value is named by, with the object it holds if another analyzed artifact creates it. */
    private AVal namedField(StaticField field, String key) {
        final AVal.Passed held = reads.externalReturns().inOtherArtifact(field.owner()) ? reads.externalField(key) : null;
        if (held == ExternalReturns.PENDING) {
            return AVal.PENDING;
        }
        return held == null ? AVal.constant(field)
                : new AVal(Set.of(field), AVal.Completeness.EXACT, 0, Set.of(), AVal.of(held).objects(), 0);
    }

    private void field(Frame frame, FieldInstruction fi, int index) {
        final int line = lines[index];
        final String fieldName = fi.name().stringValue();
        final String key = models.declaredField(fi.owner().asInternalName() + "." + fieldName);
        final String owner = key.substring(0, key.length() - fieldName.length() - 1);
        final int size = TypeKind.from(fi.typeSymbol()).slotSize();
        switch (fi.opcode()) {
            case GETSTATIC -> {
                final AVal v = reads.field(key);
                if (given != null && fieldName.startsWith("$SwitchMap$")
                        && fi.typeSymbol().descriptorString().equals("[I")) {
                    frame.push(AVal.constant(new SwitchMap(owner, fieldName)));
                } else if (given != null && models.isEnumConstantField(key)) {
                    frame.push(enumConstant(new StaticField(owner, fieldName)), size);
                } else if (v != null) {
                    frame.push(v, size);
                } else if (namedByField(fi, owner)) {
                    frame.push(namedField(new StaticField(owner, fieldName), key), size);
                } else {
                    final AVal.Passed ext = !models.hasClass(owner) ? reads.externalField(key) : null;
                    if (JarModels.MAPS.empties().contains(key)) {
                        frame.push(emptyMap(reads.siteId(method, index), line), size);
                    } else if (ext == ExternalReturns.PENDING) {
                        frame.push(AVal.PENDING, size);
                    } else if (ext != null) {
                        frame.push(AVal.of(ext).reportedAt(AVal.Cause.FIELD, key, method, line), size);
                    } else {
                        frame.push(AVal.unknown(AVal.Unknown.of(AVal.Cause.FIELD, key, method, line)), size);
                    }
                }
            }
            case GETFIELD -> {
                final AVal receiver = frame.pop();
                final AVal field = reads.field(key);
                final AVal unknown = AVal.unknown(AVal.Unknown.of(AVal.Cause.FIELD, key, method, line));
                if (isNameOrSize(fi) && field != null) {
                    // what's stored from a parameter is followed up from this without it
                    fieldsOf = fieldsOf.or(new GivenOnes(receiver.mayBeThis() && field.mayDifferByObject(),
                            field.mayDifferByObject() || !field.stored().isEmpty() ? receiver.params() : 0));
                }
                final AVal read = heap.read(field, key, isNameOrSize(fi), receiver, method, index, unknown);
                frame.push(bound(read), size);
            }
            case PUTSTATIC -> stores.put(index, new Store.ToStatic(key, stored(frame, key)));
            default -> {
                final AVal value = stored(frame, key);
                stores.put(index, new Store.ToField(frame.pop(), key, value, reads.siteId(method, index)));
            }
        }
    }

    /** Takes the value stored into a field off the stack; its arrays leave the method. */
    private AVal stored(Frame frame, String field) {
        final AVal value = frame.pop();
        if (models.isPrivateArrayField(field)) {
            frame.leave(heap.arraysOf(value));
        } else {
            leave(frame, value);
        }
        return value;
    }

    /** An empty map of the JDK's, taken for one made at the site: nothing is known to be put into it. */
    private AVal emptyMap(int site, int line) {
        origins.put(site, new Origin.New("java/util/Map"));
        return AVal.allocated(site, AVal.Unknown.of(AVal.Cause.OBJECT, "new java/util/Map", method, line));
    }

    private AVal newArray(int index, String type, int dimensions) {
        final int id = reads.siteId(method, index);
        origins.put(id, new Origin.New(type));
        final AVal array = AVal.allocated(id, AVal.Unknown.of(AVal.Cause.OBJECT, "new " + type, method, lines[index]));
        if (dimensions > 1) {
            // the inner arrays aren't followed: the elements may be anything
            stores.put(index, new Store.ToArray(array,
                    AVal.unknown(AVal.Unknown.of(AVal.Cause.OBJECT, "new " + type.substring(1), method, -1))));
        }
        return array;
    }

    private AVal passedArray(AVal arg, int line, Set<Integer> left) {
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

    private AVal returnedBy(String key, AVal[] args, AVal receiver, int index) {
        final AVal returned = reads.returned(key);
        if (returned == null) {
            return AVal.unknown(AVal.Unknown.of(AVal.Cause.LIMIT, "summary " + key, method, lines[index]));
        }
        final AVal here = heap.onCall(returned, receiver, args, key, method, index);
        return here == AVal.PENDING ? here : here.inCaller(args);
    }

    private void invoke(Frame frame, InvokeInstruction ii, int index) {
        final int line = lines[index];
        final MethodTypeDesc t = ii.typeSymbol();
        final AVal[] args = new AVal[t.parameterCount()];
        for (int p = args.length - 1; p >= 0; p--) {
            args[p] = frame.pop();
        }
        final boolean isStatic = ii.opcode() == Opcode.INVOKESTATIC;
        final AVal receiver = isStatic ? AVal.UNKNOWN : frame.pop();
        final String owner = ii.owner().asInternalName();
        final String name = ii.name().stringValue();
        final String desc = ii.type().stringValue();

        final int id = reads.siteId(method, index);
        final CallSite cs = calls.computeIfAbsent(index, k -> {
            final CallSite c = new CallSite(id, method, source, owner, name, desc, isStatic, line, args.length);
            c.index = index;
            c.special = ii.opcode() == Opcode.INVOKESPECIAL;
            Arrays.fill(c.args, AVal.NONE);
            if (!isStatic) {
                c.receiver = AVal.NONE;
            }
            return c;
        });
        cs.receiver = cs.receiver.merge(receiver);
        for (int p = 0; p < args.length; p++) {
            cs.args[p] = cs.args[p]
                    .merge(t.parameterType(p).isArray() ? passedArray(args[p], line, frame.leftArrays()) : args[p]);
        }
        for (AVal arg : args) {
            leave(frame, arg);
        }
        if (Callee.isVirtual(cs)) {
            // of all paths reaching the call, as its receiver is
            cs.receiverTypes = heap.allocatedTypes(cs.receiver);
        }

        final boolean isVoid = t.returnType().descriptorString().equals("V");
        AVal result = AVal.NONE;
        if (args.length == 0 && isStatic && JarModels.MAPS.empties().contains(owner + "." + name + desc)) {
            cs.created = id;
            result = emptyMap(id, line);
        } else if (name.equals("<init>")) {
            for (AVal.Ref o : receiver.objects()) {
                if (o instanceof AVal.Alloc a && newSites.contains(a.site())) {
                    cs.created = a.site();
                }
            }
        } else if (!isVoid) {
            cs.created = id;
            final String callee = owner + "." + name + desc;
            final MapContracts.Method contract = JarModels.MAPS.match(owner, name, desc);
            final Callee runs = Callee.of(reads, heap, cs, callee, receiver);
            final String target = runs.here();
            final ExternalReturns.Summary external = runs.summary(reads);
            final String implemented = target != null ? target
                    : isStatic ? null : models.implementation(owner, name + desc);
            final boolean summarized = external != null && external != ExternalReturns.PENDING_SUMMARY;
            final boolean returnsReceiver = implemented != null && reads.returnsReceiver(implemented)
                    || !isStatic && summarized && external.returnsReceiver();
            final boolean lookup = contract != null && contract.kind() == MapContracts.Kind.get
                    && contract.key() < args.length;
            final Origin.Call call = new Origin.Call(target, target == null,
                    target != null || summarized ? cs.args.clone() : null, returnsReceiver ? cs.receiver : null,
                    lookup ? new Origin.Lookup(cs.receiver, cs.args[contract.key()]) : null,
                    summarized && !external.returnedTypes().isEmpty() ? external.returnedTypes() : null,
                    summarized ? external.value().objects() : null);
            // for some classes, not what the call gives for any
            origins.put(id, call.after(classes == null ? heap.origin(id) : origins.get(id), summarized));
            if (!lookup && contract != null && contract.value() != null && contract.value() < args.length) {
                stores.put(index, new Store.ToMap(cs.receiver, cs.args[contract.key()], cs.args[contract.value()]));
            }
            AVal folded = owner.equals("java/lang/String") ? Operations.stringMethod(name, receiver, args) : null;
            if (folded == null && given != null) {
                folded = constantTest(cs, receiver, args);
            }
            final JarModels.Overrides union = folded == null && target == null && external == null
                    ? runs.overrides(reads, cs, callee)
                    : null;
            if (folded != null) {
                result = target == null ? folded
                        : folded.merge(returnedBy(target, args, receiver, index));
            } else if (target != null) {
                final AVal summary = reads.returned(target);
                if (summary == AVal.PENDING) {
                    // its caller is interpreted again once its summary is made
                    result = AVal.PENDING;
                } else {
                    final AVal evaluated = given != null && summary != null && summary.selectors() != 0
                            ? reads.evaluated(target, summary.selectors(), args, given)
                            : classes != null && summary != null ? reads.returnedGiven(target, summary, given(receiver, args))
                                    : null;
                    result = evaluated == null ? returnedBy(target, args, receiver, index)
                            : heap.onCall(evaluated, receiver, args, target, method, index);
                    if (result != AVal.PENDING) {
                        result = (evaluated == null ? result : result.inCaller(args)).withObject(new AVal.Result(id));
                    }
                    if (result == AVal.PENDING) {
                        // what the receiver's fields hold isn't known yet
                    } else if (summary == null || summary.completeness() != AVal.Completeness.EXACT) {
                        result = result.selectedBy(argumentDependence(receiver, args));
                    }
                }
            } else if (external == ExternalReturns.PENDING_SUMMARY) {
                // its caller is interpreted again once its summary is made
                result = AVal.PENDING;
            } else if (external != null) {
                final AVal.Passed extVal = external.value();
                final AVal evaluated = given != null && extVal.selectors() != 0
                        ? reads.externalEvaluated(runs.elsewhere(), extVal.selectors(), args)
                        : classes != null
                                ? reads.externalReturnedGiven(runs.elsewhere(), AVal.of(extVal), given(receiver, args))
                                : null;
                // before the arguments go in: only what's lost in the other artifact is reported here
                final AVal returned = (evaluated == null ? AVal.of(extVal) : evaluated)
                        .reportedAt(AVal.Cause.CALL, ii.owner().asInternalName() + "." + ii.name().stringValue(), method, line);
                result = heap.onCall(returned, receiver, args, runs.elsewhere(), method, index);
                if (result != AVal.PENDING) {
                    result = result.inCaller(args).withObject(new AVal.Result(id));
                }
                if (result != AVal.PENDING && extVal.completeness() != AVal.Completeness.EXACT) {
                    result = result.selectedBy(argumentDependence(receiver, args));
                }
            } else if (union != null) {
                AVal merged = union.complete() ? AVal.NONE
                        : AVal.unknown(AVal.Unknown.of(AVal.Cause.LIMIT, "overrides " + callee, method, line));
                boolean exact = union.complete();
                boolean pending = false;
                for (String m : union.methods()) {
                    final AVal summary = reads.returned(m);
                    pending |= summary == AVal.PENDING;
                    exact &= summary != null && summary.completeness() == AVal.Completeness.EXACT;
                    final AVal of = returnedBy(m, args, receiver, index);
                    pending |= of == AVal.PENDING;
                    merged = merged.merge(of);
                }
                // a target's summary not made yet: its caller is interpreted again once it is
                result = pending ? AVal.PENDING : merged.withObject(new AVal.Result(id));
                if (!exact && !pending) {
                    result = result.selectedBy(argumentDependence(receiver, args));
                }
            } else {
                final Set<AVal.Unknown> causes = opaqueCause(ii, contract, receiver, args, line);
                // computed from no value yet: its caller is interpreted again once that's made
                result = causes == null ? AVal.PENDING
                        : AVal.result(id, causes).selectedBy(argumentDependence(receiver, args));
            }
        }
        if (!isVoid) {
            frame.push(bound(result), TypeKind.from(t.returnType()).slotSize());
        }
    }

    /** Whether a field's type is that of names and sizes, which are told apart by object. */
    private static boolean isNameOrSize(FieldInstruction fi) {
        final String type = fi.typeSymbol().descriptorString();
        return type.equals("Ljava/lang/String;") || type.equals("I");
    }

    /** Why a call's result isn't known, or {@code null} if it's computed from no value yet ({@link AVal#PENDING}). */
    private Set<AVal.Unknown> opaqueCause(InvokeInstruction ii, MapContracts.Method contract, AVal receiver, AVal[] args,
            int line) {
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
        if (Operations.computesText(owner)) {
            final AVal computed = Operations.computedText(detail, ii.opcode() == Opcode.INVOKESTATIC ? null : receiver, args,
                    method, line);
            return computed == AVal.PENDING ? null : computed.causes();
        }
        return Set.of(AVal.Unknown.of(AVal.Cause.CALL, detail, method, line));
    }

    /** A value read with the constants given in place of what fields hold. */
    private AVal bound(AVal value) {
        return given == null ? value : given.bind(value);
    }

    private AVal boundValue(Object constant) {
        return constant instanceof StaticField f ? enumConstant(f) : AVal.constant(constant);
    }

    private AVal enumConstant(StaticField f) {
        final String key = f.owner() + "." + f.name();
        final AVal v = models.isEnumConstantField(key) ? reads.field(key) : null;
        return new AVal(Set.of(f), AVal.Completeness.EXACT, 0, Set.of(), v == null ? Set.of() : v.objects(), 0);
    }

    private AVal switchCase(Frame frame) {
        final Set<Object> array = frame.peek(1).exactConsts();
        final Integer ordinal = Operations.exactInt(frame.peek(0));
        if (array == null || array.size() != 1 || !(array.iterator().next() instanceof SwitchMap map) || ordinal == null) {
            return null;
        }
        final Integer c = reads.switchMapCase(map.owner(), map.name(), ordinal);
        // an ordinal the map doesn't list is the switch's default, 0
        return AVal.constant(c == null ? 0 : c);
    }

    private void switchOn(Frame frame, Label defaultTarget, List<SwitchCase> cases, int i) {
        final Integer key = given != null ? Operations.exactInt(frame.peek(0)) : null;
        meeting.branchOn(i, frame.pop().dependsOn());
        if (key != null) {
            final int k = key;
            Label target = defaultTarget;
            for (SwitchCase c : cases) {
                if (c.caseValue() == k) {
                    target = c.target();
                    break;
                }
            }
            flow(labels.get(target), frame);
            return;
        }
        flow(labels.get(defaultTarget), frame);
        for (SwitchCase c : cases) {
            flow(labels.get(c.target()), frame);
        }
    }

    private AVal constantTest(CallSite cs, AVal receiver, AVal[] args) {
        if (!cs.isStatic && receiver != null) {
            final Set<Object> e = receiver.exactConsts();
            if (e != null && e.size() == 1 && e.iterator().next() instanceof StaticField f && args.length == 0) {
                if (cs.name.equals("ordinal") && cs.descriptor.equals("()I")) {
                    final Integer ordinal = reads.enumOrdinals(f.owner()).get(f.name());
                    return ordinal == null ? null : AVal.constant(ordinal);
                }
                if (cs.name.equals("name") && cs.descriptor.equals("()Ljava/lang/String;")
                        && models.isEnumConstantField(f.owner() + "." + f.name())) {
                    return AVal.constant(f.name());
                }
            }
        }
        return cs.owner.equals("java/lang/String") ? Operations.stringTest(cs.name, receiver, args) : null;
    }

    /** The objects a call gives the method it runs. */
    private GivenObjects given(AVal receiver, AVal[] args) {
        @SuppressWarnings("unchecked")
        final Map<String, Set<Integer>>[] params = new Map[args.length];
        for (int p = 0; p < params.length; p++) {
            params[p] = heap.objectsOf(args[p]);
        }
        return GivenObjects.of(heap.objectsOf(receiver), params);
    }

    private static long argumentDependence(AVal receiver, AVal[] args) {
        long from = receiver.dependsOn();
        for (AVal a : args) {
            from |= a.dependsOn();
        }
        return from;
    }

    /**
     * A call site for a method reference, or {@code null} for lambdas and other dynamic calls.
     *
     * @param id the invokedynamic instruction
     * @param index its index
     * @return the call site, with unknown receiver and arguments, or {@code null}
     */
    private CallSite methodReference(InvokeDynamicInstruction id, int index) {
        final int line = lines[index];
        final int site = reads.siteId(method, index);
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

    private void invokeDynamic(Frame frame, InvokeDynamicInstruction id, int index) {
        final int line = lines[index];
        final CallSite ref = methodReference(id, index);
        if (ref != null) {
            calls.putIfAbsent(index, ref);
        }
        final MethodTypeDesc t = id.typeSymbol();
        final AVal[] args = new AVal[t.parameterCount()];
        for (int p = args.length - 1; p >= 0; p--) {
            args[p] = frame.pop();
            leave(frame, args[p]);
        }
        if (t.returnType().descriptorString().equals("V")) {
            return;
        }
        final LambdaClass lambda = LambdaClass.of(id);
        if (lambda != null) {
            // a number of its own: a method reference's is that of what the method referred to makes
            final int made = reads.siteId(method, ~index);
            origins.put(made, new Origin.New(lambda.name()));
            frame.push(AVal.allocated(made,
                    AVal.Unknown.of(AVal.Cause.OBJECT, "new lambda of " + lambda.type(), method, line)), 1);
            return;
        }
        AVal result = AVal
                .unknown(AVal.Unknown.of(AVal.Cause.OBJECT, "invokedynamic " + id.name().stringValue(), method, line));
        if (id.bootstrapMethod().methodName().equals("makeConcatWithConstants")
                && !id.bootstrapArgs().isEmpty()
                && id.bootstrapArgs().get(0) instanceof String recipe) {
            result = Operations.concatenation(recipe, id.bootstrapArgs().subList(1, id.bootstrapArgs().size()), args, method,
                    line);
        }
        frame.push(result, TypeKind.from(t.returnType()).slotSize());
    }

}
