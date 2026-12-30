package io.github.aloubyansky.cryptid.program;

import java.lang.constant.DirectMethodHandleDesc;
import java.lang.constant.MethodTypeDesc;

import io.smallrye.classfile.instruction.InvokeDynamicInstruction;

/**
 * The class of the objects a lambda or method reference makes: the JVM creates it at run time, so no
 * class file has it. Its {@linkplain #name() name} says all of it, so that an object can be of it as
 * of any other class, in each JAR.
 *
 * @param type the interface it implements, internal name
 * @param member the method of the interface it implements, {@code name+descriptor}
 * @param runs the method that runs, {@code owner.name+descriptor}, its parameters those of the
 *        member; or {@code null} if it's given more, i.e. what's captured, or an object it's called on
 */
public record LambdaClass(String type, String member, String runs) {

    /** In no name of a class file's class, as it has a {@code ;}. */
    private static final String MARK = "$$Lambda;";

    /**
     * The class an instruction makes an object of.
     *
     * @param id the instruction
     * @return the class, or {@code null} if it makes no lambda or method reference
     */
    public static LambdaClass of(InvokeDynamicInstruction id) {
        final DirectMethodHandleDesc bootstrap = id.bootstrapMethod();
        if (!bootstrap.owner().descriptorString().equals("Ljava/lang/invoke/LambdaMetafactory;")
                || id.bootstrapArgs().size() < 2
                || !(id.bootstrapArgs().get(0) instanceof MethodTypeDesc implemented)
                || !(id.bootstrapArgs().get(1) instanceof DirectMethodHandleDesc target)) {
            return null;
        }
        final String type = id.typeSymbol().returnType().descriptorString();
        final boolean same = id.typeSymbol().parameterCount() == 0
                && (target.kind() == DirectMethodHandleDesc.Kind.STATIC
                        || target.kind() == DirectMethodHandleDesc.Kind.INTERFACE_STATIC);
        return new LambdaClass(type.substring(1, type.length() - 1),
                id.name().stringValue() + implemented.descriptorString(),
                same ? GraphFacts.internalName(target) + "." + target.methodName() + target.lookupDescriptor() : null);
    }

    /**
     * Reads a class's name.
     *
     * @param name the internal name of any class
     * @return the class, or {@code null} if it's not a lambda's
     */
    static LambdaClass named(String name) {
        final int mark = name.indexOf(MARK);
        if (mark < 0) {
            return null;
        }
        final int member = mark + MARK.length();
        final int runs = name.indexOf('=', member);
        return new LambdaClass(name.substring(0, mark), name.substring(member, runs),
                runs + 1 == name.length() ? null : name.substring(runs + 1));
    }

    /**
     * Its name, as {@link #named} reads it.
     *
     * @return the name
     */
    public String name() {
        return type + MARK + member + "=" + (runs == null ? "" : runs);
    }
}
