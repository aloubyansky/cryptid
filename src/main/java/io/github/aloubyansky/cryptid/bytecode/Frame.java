package io.github.aloubyansky.cryptid.bytecode;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

import io.smallrye.classfile.Opcode;

/**
 * The interpreter's frame: local variable slots and a primitive-backed operand stack keeping
 * per-slot width ({@code long}/{@code double}) without boxing.
 */
final class Frame {
    private static final int INITIAL_STACK = 8;

    private AVal[] locals;
    private AVal[] stack;
    private boolean[] wide;
    private int sp;
    /** The arrays that left the method on the paths here, by allocation site; shared, replaced on change. */
    private Set<Integer> leftArrays = Set.of();

    Frame(int localCount) {
        locals = new AVal[localCount];
        Arrays.fill(locals, AVal.UNKNOWN);
        stack = new AVal[INITIAL_STACK];
        wide = new boolean[INITIAL_STACK];
    }

    private Frame(AVal[] locals, Set<Integer> leftArrays) {
        this.locals = locals;
        this.leftArrays = leftArrays;
        this.stack = new AVal[4];
        this.wide = new boolean[4];
    }

    private Frame(AVal[] locals, AVal[] stack, boolean[] wide, int sp, Set<Integer> leftArrays) {
        this.locals = locals;
        this.stack = stack;
        this.wide = wide;
        this.sp = sp;
        this.leftArrays = leftArrays;
    }

    Frame copy() {
        final int cap = Math.max(INITIAL_STACK, sp);
        return new Frame(locals.clone(), Arrays.copyOf(stack, cap), Arrays.copyOf(wide, cap), sp, leftArrays);
    }

    /**
     * The frame an exception handler starts with, if this is the one where it's thrown: the
     * locals as here, and the exception alone on the stack.
     */
    Frame atHandler(AVal exception) {
        final Frame handler = new Frame(locals.clone(), leftArrays);
        handler.push(exception);
        return handler;
    }

    /**
     * Merges an arriving state into this one at {@code at}.
     *
     * @return {@code true} if any local, stack slot, width or leaked-array set changed
     */
    boolean merge(Frame o, MeetingPoints meeting, int at) {
        boolean changed = false;
        if (o.locals.length > locals.length) {
            final int old = locals.length;
            locals = Arrays.copyOf(locals, o.locals.length);
            Arrays.fill(locals, old, locals.length, AVal.UNKNOWN);
            changed = true;
        }
        for (int i = 0; i < o.locals.length; i++) {
            final AVal m = meeting.meet(locals[i], o.locals[i], at);
            changed |= m != locals[i];
            locals[i] = m;
        }
        final int common = Math.min(sp, o.sp);
        for (int i = 0; i < common; i++) {
            final AVal m = meeting.meet(stack[i], o.stack[i], at);
            changed |= m != stack[i];
            stack[i] = m;
            if (o.wide[i] && !wide[i]) {
                wide[i] = true;
                changed = true;
            }
        }
        if (!leftArrays.containsAll(o.leftArrays)) {
            final Set<Integer> union = new HashSet<>(leftArrays);
            union.addAll(o.leftArrays);
            leftArrays = union;
            changed = true;
        }
        return changed;
    }

    /** The arrays that left the method on the paths here, by allocation site. */
    Set<Integer> leftArrays() {
        return leftArrays;
    }

    /** Adds arrays leaving the method here. */
    void leave(Set<Integer> arrays) {
        if (!leftArrays.containsAll(arrays)) {
            final Set<Integer> union = new HashSet<>(leftArrays);
            union.addAll(arrays);
            leftArrays = union;
        }
    }

    /** Pushes a value taking one slot. */
    void push(AVal v) {
        push(v, 1);
    }

    /** Pushes a value taking {@code size} slots, one or two. */
    void push(AVal v, int size) {
        push(v, size == 2);
    }

    private void push(AVal v, boolean twoSlots) {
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

    /** The entry some entries below the top, {@link AVal#UNKNOWN} if there's none. */
    AVal peek(int below) {
        return sp > below ? stack[sp - 1 - below] : AVal.UNKNOWN;
    }

    /** Whether the top entry takes two slots. */
    private boolean topWide() {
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

    /** Runs an instruction moving stack slots, by the JVM's rules for values taking one or two slots, without allocation. */
    void moveSlots(Opcode op) {
        switch (op) {
            case POP -> pop();
            case POP2 -> {
                final boolean w1 = topWide();
                pop();
                if (!w1) {
                    pop();
                }
            }
            case DUP -> {
                final boolean w = topWide();
                final AVal v = pop();
                push(v, w);
                push(v, w);
            }
            case DUP_X1 -> {
                final boolean w1 = topWide();
                final AVal v1 = pop();
                final boolean w2 = topWide();
                final AVal v2 = pop();
                push(v1, w1);
                push(v2, w2);
                push(v1, w1);
            }
            case DUP_X2 -> {
                final boolean w1 = topWide();
                final AVal v1 = pop();
                final boolean w2 = topWide();
                final AVal v2 = pop();
                if (w2) {
                    push(v1, w1);
                    push(v2, true);
                    push(v1, w1);
                } else {
                    final boolean w3 = topWide();
                    final AVal v3 = pop();
                    push(v1, w1);
                    push(v3, w3);
                    push(v2, false);
                    push(v1, w1);
                }
            }
            case DUP2 -> {
                final boolean w1 = topWide();
                final AVal v1 = pop();
                if (w1) {
                    push(v1, true);
                    push(v1, true);
                } else {
                    final boolean w2 = topWide();
                    final AVal v2 = pop();
                    push(v2, w2);
                    push(v1, false);
                    push(v2, w2);
                    push(v1, false);
                }
            }
            case DUP2_X1 -> {
                final boolean w1 = topWide();
                final AVal v1 = pop();
                if (w1) {
                    final boolean w2 = topWide();
                    final AVal v2 = pop();
                    push(v1, true);
                    push(v2, w2);
                    push(v1, true);
                } else {
                    final boolean w2 = topWide();
                    final AVal v2 = pop();
                    final boolean w3 = topWide();
                    final AVal v3 = pop();
                    push(v2, w2);
                    push(v1, false);
                    push(v3, w3);
                    push(v2, w2);
                    push(v1, false);
                }
            }
            case DUP2_X2 -> {
                final boolean w1 = topWide();
                final AVal v1 = pop();
                if (w1) {
                    final boolean w2 = topWide();
                    final AVal v2 = pop();
                    if (w2) {
                        push(v1, true);
                        push(v2, true);
                        push(v1, true);
                    } else {
                        final boolean w3 = topWide();
                        final AVal v3 = pop();
                        push(v1, true);
                        push(v3, w3);
                        push(v2, false);
                        push(v1, true);
                    }
                } else {
                    final boolean w2 = topWide();
                    final AVal v2 = pop();
                    final boolean w3 = topWide();
                    final AVal v3 = pop();
                    if (w3) {
                        push(v2, w2);
                        push(v1, false);
                        push(v3, true);
                        push(v2, w2);
                        push(v1, false);
                    } else {
                        final boolean w4 = topWide();
                        final AVal v4 = pop();
                        push(v2, w2);
                        push(v1, false);
                        push(v4, w4);
                        push(v3, false);
                        push(v2, w2);
                        push(v1, false);
                    }
                }
            }
            case SWAP -> {
                final boolean w1 = topWide();
                final AVal v1 = pop();
                final boolean w2 = topWide();
                final AVal v2 = pop();
                push(v1, w1);
                push(v2, w2);
            }
            default -> {
            }
        }
    }
}
