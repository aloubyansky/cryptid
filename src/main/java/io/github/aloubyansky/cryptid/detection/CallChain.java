package io.github.aloubyansky.cryptid.detection;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import io.github.aloubyansky.cryptid.bytecode.CallSite;

/**
 * The call sites followed into callees to reach a call, outermost first: so that a parameter used
 * in a callee resolves to the argument of the caller the object came from, and a returned object
 * goes back to that caller only.
 *
 * <p>
 * Immutable, as a linked list from the innermost call out: entering a call shares the chain it
 * extends instead of copying it. Two chains are equal if they follow the same call sites, by
 * identity; the hash is computed once.
 */
public final class CallChain {

    /** No call followed: the method of the call being resolved. */
    public static final CallChain ROOT = new CallChain(null, null);

    private final CallSite top;
    private final CallChain parent;
    private final int depth;
    private final int hash;

    private CallChain(CallSite top, CallChain parent) {
        this.top = top;
        this.parent = parent;
        this.depth = parent == null ? 0 : parent.depth + 1;
        this.hash = parent == null ? 0 : 31 * parent.hash + System.identityHashCode(top);
    }

    /**
     * Follows a call into its callee.
     *
     * @param cs the call
     * @return this chain with the call appended
     */
    CallChain enter(CallSite cs) {
        return new CallChain(cs, this);
    }

    /**
     * The innermost call followed.
     *
     * @return the last call site; the chain must not be the root
     */
    CallSite top() {
        return top;
    }

    /**
     * Returns from the innermost call followed.
     *
     * @return this chain without its last call site; the chain must not be the root
     */
    CallChain leave() {
        return parent;
    }

    /**
     * Whether no call was followed.
     *
     * @return {@code true} for the method of the call being resolved
     */
    boolean isRoot() {
        return parent == null;
    }

    /**
     * Whether a call site was followed.
     *
     * @param cs the call site
     * @return {@code true} if it's on the chain
     */
    boolean contains(CallSite cs) {
        for (CallChain c = this; c.parent != null; c = c.parent) {
            if (c.top == cs) {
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

    /**
     * The call sites followed.
     *
     * @return them, outermost first
     */
    public List<CallSite> frames() {
        final List<CallSite> result = new ArrayList<>(depth);
        for (CallChain c = this; c.parent != null; c = c.parent) {
            result.add(c.top);
        }
        Collections.reverse(result);
        return result;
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
            if (a.top != b.top) {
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
        return frames().toString();
    }
}
