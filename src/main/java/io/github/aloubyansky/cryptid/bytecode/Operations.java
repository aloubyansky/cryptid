package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import io.smallrye.classfile.Opcode;

/**
 * What an operation gives for the values it's given: arithmetic, conversions, comparisons, string
 * methods and concatenation. It knows values only, neither the program nor what's found of it.
 *
 * <p>
 * An operation is folded on operands that are exactly one constant. Otherwise its result isn't
 * known, but which parameters it depends on is, and why, see {@link AVal#computed}.
 */
final class Operations {

    private Operations() {
    }

    /**
     * A constant loaded by an instruction.
     *
     * @param value the constant
     * @return its value, or {@code null} for one that isn't followed: {@code null}, a class, a method handle
     */
    static AVal constant(Object value) {
        return value instanceof String || value instanceof Integer || value instanceof Long || value instanceof Float
                || value instanceof Double ? AVal.constant(value) : null;
    }

    /**
     * What an arithmetic instruction, a comparison or {@code arraylength} gives.
     *
     * @param operation the instruction
     * @param operands its operands, the top of the stack first
     * @param method the method it's in
     * @param line its line
     * @return the result
     */
    static AVal arithmetic(Opcode operation, List<AVal> operands, String method, int line) {
        return computed(operands, operation.name().toLowerCase(Locale.ROOT), method, line);
    }

    /** What converting a number to another type gives. */
    static AVal conversion(AVal value, String method, int line) {
        return computed(List.of(value), "conversion", method, line);
    }

    /** What {@code instanceof} gives. */
    static AVal instanceOf(AVal value, String method, int line) {
        return computed(List.of(value), "instanceof", method, line);
    }

    private static AVal computed(List<AVal> operands, String operation, String method, int line) {
        return AVal.computed(operands, AVal.Unknown.of(AVal.Cause.COMPUTED, operation, method, line));
    }

    /**
     * Whether a conditional branch is taken, where its operands decide it.
     *
     * @param branch the instruction
     * @param below the operand below the top of the stack, {@link AVal#UNKNOWN} if there's none
     * @param top the operand on top of the stack, {@link AVal#UNKNOWN} if there's none
     * @return whether it's taken, or {@code null} if that isn't known or it isn't conditional
     */
    static Boolean taken(Opcode branch, AVal below, AVal top) {
        switch (branch) {
            case IFEQ, IFNE, IFLT, IFGE, IFGT, IFLE -> {
                final Integer v = exactInt(top);
                return v == null ? null : compares(branch, v, 0);
            }
            case IF_ICMPEQ, IF_ICMPNE, IF_ICMPLT, IF_ICMPGE, IF_ICMPGT, IF_ICMPLE -> {
                final Integer a = exactInt(below);
                final Integer b = exactInt(top);
                return a == null || b == null ? null : compares(branch, a, b);
            }
            case IF_ACMPEQ, IF_ACMPNE -> {
                final Set<Object> a = below.exactConsts();
                final Set<Object> b = top.exactConsts();
                if (a == null || b == null || a.size() != 1 || b.size() != 1) {
                    return null;
                }
                return a.equals(b) == (branch == Opcode.IF_ACMPEQ);
            }
            case IFNULL, IFNONNULL -> {
                return top.exactConsts() == null ? null : branch == Opcode.IFNONNULL;
            }
            default -> {
                return null;
            }
        }
    }

    private static boolean compares(Opcode branch, int a, int b) {
        return switch (branch) {
            case IFEQ, IF_ICMPEQ -> a == b;
            case IFNE, IF_ICMPNE -> a != b;
            case IFLT, IF_ICMPLT -> a < b;
            case IFGE, IF_ICMPGE -> a >= b;
            case IFGT, IF_ICMPGT -> a > b;
            default -> a <= b;
        };
    }

    /** The number a value is, if it's exactly that one, else {@code null}. */
    static Integer exactInt(AVal v) {
        final Set<Object> c = v.exactConsts();
        return c != null && c.size() == 1 && c.iterator().next() instanceof Integer i ? i : null;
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
        final Set<Object> consts = v.exactConsts();
        return consts != null && consts.size() == 1 && v.causes().isEmpty() ? consts.iterator().next() : null;
    }

    /** Whether a class is a string or a builder of one, whose methods compute text. */
    static boolean computesText(String owner) {
        return owner.equals("java/lang/String") || owner.equals("java/lang/StringBuilder")
                || owner.equals("java/lang/StringBuffer");
    }

    /**
     * What a call to a method of {@link String} gives for exact constants: another case, trimmed,
     * or a constant as text.
     *
     * @param name the method's name
     * @param receiver the string it's called on, {@link AVal#UNKNOWN} for a static method
     * @param args its arguments
     * @return the result, or {@code null} if it isn't folded
     */
    static AVal stringMethod(String name, AVal receiver, AVal[] args) {
        final String str = AVal.text(exactSingle(receiver));
        if (str != null) {
            switch (name) {
                case "toUpperCase", "toLowerCase", "trim", "intern", "toString" -> {
                    if (args.length == 0 || name.startsWith("to") && args.length == 1) {
                        final String v = switch (name) {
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
        return name.equals("valueOf") && single != null ? AVal.constant(String.valueOf(single)) : null;
    }

    /**
     * What a test of a string gives for constants, as a {@code switch} on a string or a comparison
     * does: its hash code, or whether it's empty or equals another.
     *
     * @param name the method's name
     * @param receiver the string it's called on
     * @param args its arguments
     * @return the result, or {@code null} if it isn't folded
     */
    static AVal stringTest(String name, AVal receiver, AVal[] args) {
        final Set<Object> r = receiver.exactConsts();
        if (r == null || r.size() != 1 || !(r.iterator().next() instanceof String str)) {
            return null;
        }
        final Set<Object> a = args.length == 1 ? args[0].exactConsts() : null;
        final Object arg = a != null && a.size() == 1 ? a.iterator().next() : null;
        return switch (name) {
            case "hashCode" -> args.length == 0 ? AVal.constant(str.hashCode()) : null;
            case "isEmpty" -> args.length == 0 ? AVal.constant(str.isEmpty() ? 1 : 0) : null;
            case "equals" -> arg != null ? AVal.constant(str.equals(arg) ? 1 : 0) : null;
            case "equalsIgnoreCase" -> arg instanceof String o ? AVal.constant(str.equalsIgnoreCase(o) ? 1 : 0) : null;
            default -> null;
        };
    }

    /**
     * What a method computing text gives where it isn't folded.
     *
     * @param called the method, {@code owner.name}
     * @param receiver what it's called on, or {@code null} for a static method
     * @param args its arguments
     * @param method the calling method
     * @param line the call's line
     * @return the result
     */
    static AVal computedText(String called, AVal receiver, AVal[] args, String method, int line) {
        final List<AVal> operands = new ArrayList<>(args.length + 1);
        if (receiver != null) {
            operands.add(receiver);
        }
        for (AVal a : args) {
            operands.add(a);
        }
        return computed(operands, called, method, line);
    }

    /**
     * What a string concatenation gives.
     *
     * @param recipe the text, with {@code \u0001} for an operand and {@code \u0002} for a constant
     * @param constants the constants, in the order the recipe has them
     * @param operands the values put in
     * @param method the method it's in
     * @param line its line
     * @return the text, or what's known of it
     */
    static AVal concatenation(String recipe, List<?> constants, AVal[] operands, String method, int line) {
        final StringBuilder sb = new StringBuilder(recipe.length() + 16);
        int operand = 0;
        int constant = 0;
        for (int r = 0; r < recipe.length(); r++) {
            final char ch = recipe.charAt(r);
            if (ch == '\u0001') {
                final Object v = operand < operands.length ? exactSingle(operands[operand++]) : null;
                if (v == null) {
                    return computed(Arrays.asList(operands), "concatenation", method, line);
                }
                sb.append(v);
            } else if (ch == '\u0002') {
                sb.append(constants.get(constant++));
            } else {
                sb.append(ch);
            }
        }
        return AVal.constant(sb.toString());
    }

    /**
     * What a method of a class literal gives, e.g. {@code Blowfish.class.getName()}.
     *
     * @param descriptor the class's descriptor, not an array's or a primitive's
     * @param name the method's name
     * @return the name, or {@code null} if the method isn't folded
     */
    static String className(String descriptor, String name) {
        final String binary = descriptor.substring(1, descriptor.length() - 1).replace('/', '.');
        return switch (name) {
            case "getName" -> binary;
            case "getSimpleName" -> {
                final String simple = binary.substring(Math.max(binary.lastIndexOf('.'), binary.lastIndexOf('$')) + 1);
                yield simple.isEmpty() || Character.isDigit(simple.charAt(0)) ? null : simple;
            }
            default -> null;
        };
    }
}
