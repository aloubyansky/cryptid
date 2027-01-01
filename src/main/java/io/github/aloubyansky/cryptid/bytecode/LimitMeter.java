package io.github.aloubyansky.cryptid.bytecode;

import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import io.github.aloubyansky.cryptid.Limit;
import io.github.aloubyansky.cryptid.Limits;

/**
 * An analysis's limits, and which of them it reached: for the summary at the end of a run, to choose
 * values by. What a limit made less precise is said by the answer itself ({@link Flow.Values#limits}).
 * It lives as long as the analysis. Thread-safe.
 */
public final class LimitMeter {

    private static final class Reached {
        final AtomicInteger most = new AtomicInteger();
        final Set<String> methods = ConcurrentHashMap.newKeySet();
    }

    private final Limits limits;
    private final Map<Limit, Reached> reached = new ConcurrentHashMap<>();

    /**
     * Starts with no limit reached.
     *
     * @param limits the limits
     */
    public LimitMeter(Limits limits) {
        this.limits = limits;
    }

    /**
     * The value of a limit.
     *
     * @param limit the limit
     * @return its value
     */
    public int of(Limit limit) {
        return limits.of(limit);
    }

    /**
     * Notes that a limit was reached.
     *
     * @param limit the limit
     * @param seen how many there were, as far as known: more than the limit
     * @param method the method it was reached in, {@code owner.name+descriptor}, or {@code null} if not known
     */
    public void reached(Limit limit, int seen, String method) {
        final Reached r = reached.computeIfAbsent(limit, k -> new Reached());
        r.most.accumulateAndGet(seen, Math::max);
        if (method != null) {
            r.methods.add(method);
        }
    }

    /**
     * Whether a limit was reached.
     *
     * @param limit the limit
     * @return {@code true} if it was
     */
    public boolean isReached(Limit limit) {
        return reached.containsKey(limit);
    }

    /**
     * The most there were of what's limited, where the limit was reached.
     *
     * @param limit the limit
     * @return the number, or 0 if it wasn't reached
     */
    public int most(Limit limit) {
        final Reached r = reached.get(limit);
        return r == null ? 0 : r.most.get();
    }

    /**
     * The number of methods a limit was reached in, as far as known.
     *
     * @param limit the limit
     * @return the number; 0 if it wasn't reached, or it isn't known where
     */
    public int methods(Limit limit) {
        final Reached r = reached.get(limit);
        return r == null ? 0 : r.methods.size();
    }
}
