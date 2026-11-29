package io.github.aloubyansky.cryptid.bytecode;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import java.util.ArrayList;
import java.util.HashSet;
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
     * The engine as it is, without the analyzed methods: an argument's {@link AVal} in its method,
     * and its parameters and stored parameters resolved through all callers of the method passing
     * them.
     *
     * @param callers resolves values passed in from callers; {@code null} for within methods only
     * @return the flow
     */
    static Flow of(CallResolver callers) {
        return of(callers, List.of(), null, "");
    }

    /**
     * The engine over analyzed methods: as {@link #of(CallResolver)}, except that a parameter stored
     * into a field of objects of known allocation sites resolves through the calls on those objects
     * among the methods, e.g. the constructor call after their {@code new}, located there.
     *
     * @param callers resolves values passed in from callers; {@code null} for within methods only
     * @param methods the analyzed methods, e.g. a JAR's candidates and their closure
     * @param artifact the methods' artifact, or {@code null}
     * @param prefix the artifact path followed by {@code /}, or empty
     * @return the flow
     */
    static Flow of(CallResolver callers, List<Analyzer.MethodResult> methods, ArtifactCoordinates artifact, String prefix) {
        final ObjectCalls objects = new ObjectCalls(methods);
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
            // a field set from a parameter, e.g. a constructor's: from the calls that set it, and,
            // read on this, from the objects the method's callers call it on
            for (AVal.StoredParam p : value.stored()) {
                final List<AVal.Ref> refs = new ArrayList<>(p.objects());
                if (refs.remove(AVal.RECEIVER)) {
                    hits.addAll(callers.resolveOnReceiver(site.method(),
                            new AVal.StoredParam(p.method(), p.index(), List.of(AVal.RECEIVER))));
                    if (refs.isEmpty()) {
                        continue;
                    }
                    p = new AVal.StoredParam(p.method(), p.index(), List.copyOf(refs));
                }
                objects.resolve(p, callers, artifact, prefix, new HashSet<>(), hits);
            }
            return new Values(value.consts(), hits, gap);
        };
    }
}
