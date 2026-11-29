package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * The values an argument of a call may be: the question detection asks of the engine, in place of
 * reading {@link AVal}s and resolving callers itself (see {@code docs/heap-abstraction.md}).
 *
 * <p>An answer keeps apart where a value is chosen: constants in the method of the call are
 * chosen at the call, and values passed in by callers, as parameters or as fields stored from
 * parameters, are chosen at the caller passing them, where they're reported.
 */
public interface Flow {

    /**
     * Why an answer may be incomplete.
     */
    enum Gap {
        /** Nothing is known to be missing. */
        NONE,
        /** The argument may be more constants than are tracked ({@link AVal#anyConst()}). */
        TOO_MANY
    }

    /**
     * The values of an argument.
     *
     * @param local the constants chosen in the call's method
     * @param fromCallers the constants passed in by callers, each with the call site passing it, in
     *     a stable order
     * @param gap why the answer may be incomplete
     */
    record Values(Set<Object> local, List<Callers.Hit> fromCallers, Gap gap) {}

    /**
     * The values an argument of a call may be.
     *
     * @param site the call
     * @param index the argument's index
     * @return its values
     */
    Values values(CallSite site, int index);

    /**
     * The engine as it is: an argument's {@link AVal} in its method, and its parameters and
     * stored parameters resolved through all callers of the method passing them.
     *
     * @param callers resolves values passed in from callers; {@code null} for within methods only
     * @return the flow
     */
    static Flow of(CallResolver callers) {
        return (site, index) -> {
            final AVal value = site.args()[index];
            final Gap gap = value.anyConst() ? Gap.TOO_MANY : Gap.NONE;
            if (callers == null) {
                return new Values(value.consts(), List.of(), gap);
            }
            final List<Callers.Hit> hits = new ArrayList<>();
            if (value.params() != 0) {
                hits.addAll(callers.resolve(site.method(), value.params()));
            }
            // a field set from a parameter, e.g. a constructor's: from the storing method's callers
            for (AVal.StoredParam p : value.stored()) {
                hits.addAll(callers.resolve(p.method(), 1L << p.index()));
            }
            return new Values(value.consts(), hits, gap);
        };
    }
}
