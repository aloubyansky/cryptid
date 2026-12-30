package io.github.aloubyansky.cryptid.program;

import java.lang.constant.ConstantDesc;
import java.lang.constant.DirectMethodHandleDesc;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import io.github.aloubyansky.cryptid.program.MethodFacts.Call;
import io.github.aloubyansky.cryptid.program.MethodFacts.Kind;
import io.smallrye.classfile.CodeElement;
import io.smallrye.classfile.instruction.ConstantInstruction;
import io.smallrye.classfile.instruction.InvokeDynamicInstruction;
import io.smallrye.classfile.instruction.InvokeInstruction;
import io.smallrye.classfile.instruction.NewObjectInstruction;

/** Collects a method's {@link MethodFacts} from its instructions, as whoever walks them passes them on. */
final class GraphFacts {

    private static final int[] NONE = {};

    private final Set<Call> calls = new LinkedHashSet<>();
    private final Set<String> instantiated = new LinkedHashSet<>();
    /** Created with the first one, as most methods use none. */
    private IntList staticFields;

    /** Takes the next instruction, or other element, of the method's code. */
    void accept(CodeElement el) {
        if (el instanceof InvokeInstruction ii) {
            final Kind kind = switch (ii.opcode()) {
                case INVOKESTATIC -> Kind.STATIC;
                case INVOKESPECIAL -> Kind.SPECIAL;
                case INVOKEINTERFACE -> Kind.INTERFACE;
                default -> Kind.VIRTUAL;
            };
            calls.add(new Call(kind, ii.owner().asInternalName(), ii.name().stringValue(), ii.type().stringValue(), false));
        } else if (el instanceof NewObjectInstruction n) {
            instantiated.add(n.className().asInternalName());
        } else if (el instanceof InvokeDynamicInstruction id) {
            for (ConstantDesc arg : id.bootstrapArgs()) {
                handle(arg);
            }
        } else if (el instanceof ConstantInstruction ci) {
            handle(ci.constantValue());
        }
    }

    /** Takes a static field the method reads or writes, by the number of the name its code gives it. */
    void staticField(int field) {
        if (staticFields == null) {
            staticFields = new IntList();
        }
        staticFields.addDistinct(field);
    }

    /**
     * The facts of the instructions taken.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @return its facts; empty lists for a method without code
     */
    MethodFacts facts(String method) {
        return new MethodFacts(method, List.copyOf(calls), List.copyOf(instantiated),
                staticFields == null ? NONE : staticFields.toArray());
    }

    /** Adds the method a handle refers to; handles of fields refer to none. */
    private void handle(ConstantDesc constant) {
        if (!(constant instanceof DirectMethodHandleDesc h)) {
            return;
        }
        final Kind kind;
        switch (h.kind()) {
            case STATIC, INTERFACE_STATIC -> kind = Kind.STATIC;
            case VIRTUAL -> kind = Kind.VIRTUAL;
            case INTERFACE_VIRTUAL -> kind = Kind.INTERFACE;
            case SPECIAL, INTERFACE_SPECIAL, CONSTRUCTOR -> kind = Kind.SPECIAL;
            default -> {
                return;
            }
        }
        final String owner = internalName(h);
        final boolean constructor = h.kind() == DirectMethodHandleDesc.Kind.CONSTRUCTOR;
        calls.add(new Call(kind, owner, constructor ? "<init>" : h.methodName(), h.lookupDescriptor(), true));
        if (constructor) {
            instantiated.add(owner);
        }
    }

    /** The internal name of a handle's owner. */
    static String internalName(DirectMethodHandleDesc h) {
        final String d = h.owner().descriptorString();
        return d.startsWith("L") ? d.substring(1, d.length() - 1) : d;
    }
}
