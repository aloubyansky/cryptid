package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.List;

/**
 * The calls a value or an object came through, each into the method the next one is in: a value, from where it's
 * chosen down to the method using it, of several ways the first in the order of the call sites; an object, from the
 * method it's followed from. So a parameter used in a callee resolves to the argument of the caller the object came
 * from, and a returned object goes back to that caller only.
 *
 * <p>
 * Immutable, as a linked list from the innermost call out: entering a call shares the chain it
 * extends instead of copying it. Two chains are equal if they follow the same call sites, by
 * identity; the hash is computed once.
 */
public final class CallChain {

    /** No call followed: the method of the call being resolved. */
    public static final CallChain ROOT = new CallChain(null, null);

    private final Call top;
    private final CallChain parent;
    private final int depth;
    private final int hash;

    private CallChain(Call top, CallChain parent) {
        this.top = top;
        this.parent = parent;
        this.depth = parent == null ? 0 : parent.depth + 1;
        this.hash = parent == null ? 0 : 31 * parent.hash + System.identityHashCode(top.call());
    }

    /**
     * Follows a call into its callee.
     *
     * @param call the call
     * @return this chain with the call appended
     */
    public CallChain enter(Call call) {
        return new CallChain(call, this);
    }

    /**
     * The innermost call followed.
     *
     * @return the last call; the chain must not be the root
     */
    public Call top() {
        return top;
    }

    /**
     * Returns from the innermost call followed.
     *
     * @return this chain without its last call site; the chain must not be the root
     */
    public CallChain leave() {
        return parent;
    }

    /**
     * Whether no call was followed.
     *
     * @return {@code true} for the method of the call being resolved
     */
    public boolean isRoot() {
        return parent == null;
    }

    /**
     * Whether a call site was followed.
     *
     * @param cs the call site
     * @return {@code true} if it's on the chain
     */
    public boolean contains(CallSite cs) {
        for (CallChain c = this; c.parent != null; c = c.parent) {
            if (c.top.call() == cs) {
                return true;
            }
        }
        return false;
    }

    /**
     * The number of calls followed.
     *
     * @return {@code 0} for the root
     */
    public int depth() {
        return depth;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof CallChain other) || other.hash != hash || other.depth != depth) {
            return false;
        }
        CallChain a = this;
        CallChain b = other;
        while (a.parent != null) {
            if (a.top.call() != b.top.call()) {
                return false;
            }
            if (a.parent == b.parent) {
                return true;
            }
            a = a.parent;
            b = b.parent;
        }
        return true;
    }

    @Override
    public int hashCode() {
        return hash;
    }

    @Override
    public String toString() {
        final List<String> calls = new ArrayList<>(depth);
        for (CallChain c = this; c.parent != null; c = c.parent) {
            calls.add(0, c.top.caller().method() + ":" + c.top.call().line());
        }
        return calls.toString();
    }
}
