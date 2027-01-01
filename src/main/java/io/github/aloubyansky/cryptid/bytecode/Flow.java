package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * The values an argument of a call may be: the question detection asks of the engine, in place of
 * reading {@link AVal}s and resolving callers itself (see {@code docs/heap-abstraction.md}).
 *
 * <p>
 * An answer keeps apart where a value is chosen: constants in the method of the call are
 * chosen at the call, values passed in by callers, as parameters or as fields stored from
 * parameters, are chosen at the caller passing them, and constants the method's parameters select,
 * e.g. by a {@code switch} on a name, at the callers choosing those parameters, where they're
 * reported. Where the answer may
 * be incomplete is located the same way.
 */
public interface Flow {

    /**
     * The values of an argument.
     *
     * @param local the constants chosen in the call's method
     * @param fromCallers the constants passed in by callers, each with the call site passing it, in
     *        a stable order
     * @param gaps where the answer may be incomplete, in {@link Gap#ORDER}; empty if the constants
     *        found are all the value may be, as far as followed
     */
    record Values(Set<Object> local, List<Hit> fromCallers, List<Gap> gaps) {

        /**
         * Whether the value at the call itself may be other than its constants and sources.
         *
         * @return {@code true} if it has an {@link Gap.Kind#OPEN} gap at the call
         */
        public boolean openAtCall() {
            for (Gap g : gaps) {
                if (g.kind() == Gap.Kind.OPEN && g.at() == null) {
                    return true;
                }
            }
            return false;
        }
    }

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
        return of(callers, "");
    }

    /**
     * The engine over analyzed methods: as {@link #of(CallResolver)}, except that a parameter stored
     * into a field of objects of known allocation sites resolves through the calls on those objects
     * among the methods, e.g. the constructor call after their {@code new}, located there.
     *
     * @param callers resolves values passed in from callers; {@code null} for within methods only
     * @param artifact the path of the methods' artifact, or empty
     * @return the flow
     */
    static Flow of(CallResolver callers, String artifact) {
        final ObjectCalls objects = new ObjectCalls(callers, artifact);
        return (site, index) -> {
            final AVal value = callers == null ? site.args()[index] : callers.given(site, index);
            final Gaps gaps = new Gaps();
            final List<Hit> hits = new ArrayList<>();
            if (value.consts().isEmpty() && value.params() == 0 && value.stored().isEmpty() && !value.anyConst()) {
                // nothing known here, unless it's put together from what callers pass
                final Selected computed = callers == null || value.selectors() == 0 ? null
                        : callers.select(site.method(), value.selectors(), value.consts(), true, site, index, artifact);
                if (computed != null) {
                    hits.addAll(computed.atCallers());
                }
                if (hits.isEmpty() || !computed.all()) {
                    gaps.add(Gap.Kind.UNKNOWN, site.method(), null, null, value.causes());
                }
            } else if (value.completeness() != AVal.Completeness.EXACT) {
                // Must be unknown where all that's known is chosen elsewhere: no name at the call could be said to
                // be open, and what else it may be would go unsaid. But null isn't another name
                gaps.add(value.anyConst() ? Gap.Kind.TOO_MANY
                        : value.consts().isEmpty() && !value.orOnlyNull() ? Gap.Kind.UNKNOWN : Gap.Kind.OPEN,
                        site.method(), null, null, value.causes());
            }
            if (callers == null) {
                return new Values(value.consts(), List.of(), gaps.list());
            }
            Set<Object> local = value.consts();
            if (value.selectors() != 0 && !local.isEmpty()) {
                // constants selected by the method's parameters: chosen where the callers choose those
                final Selected selected = callers.select(site.method(), value.selectors(), local,
                        value.completeness() != AVal.Completeness.EXACT, site, index, artifact);
                hits.addAll(selected.atCallers());
                for (Gap g : selected.gaps()) {
                    gaps.add(g.kind(), g.method(), g.at(), g.route(), g.causes());
                }
                if (!selected.atCall()) {
                    local = Set.of();
                }
            }
            if (value.params() != 0) {
                hits.addAll(callers.resolve(site.method(), value.params(), gaps));
            }
            // a field set from a parameter, e.g. a constructor's: from the calls that set it, and,
            // read on this, from the objects the method's callers call it on
            for (AVal.StoredParam p : value.stored()) {
                final List<AVal.Ref> refs = new ArrayList<>(p.objects());
                for (AVal.Ref o : p.objects()) {
                    if (!(o instanceof AVal.PendingKey k)) {
                        continue;
                    }
                    // a lookup by what the method's callers pass, which isn't followed up to them: any row
                    refs.remove(k);
                    final List<AVal.Ref> rows = objects.rows(k);
                    if (rows.isEmpty()) {
                        gaps.add(p.objects().size() > 1 || !value.consts().isEmpty() ? Gap.Kind.OPEN : Gap.Kind.UNKNOWN,
                                site.method(), null, null, Set.of(HeapView.UNRESOLVED_KEY));
                    }
                    refs.addAll(rows);
                }
                if (refs.isEmpty()) {
                    continue;
                }
                if (refs.remove(AVal.RECEIVER)) {
                    final List<Hit> onReceiver = callers.resolveOnReceiver(site.method(),
                            new AVal.StoredParam(p.method(), p.index(), List.of(AVal.RECEIVER)), gaps);
                    hits.addAll(onReceiver);
                    if (onReceiver.isEmpty() && callers.callsReaching(site.method()).isEmpty()) {
                        // a library's method its users call on an object it hands out: chosen there
                        gaps.add(value.consts().isEmpty() ? Gap.Kind.UNKNOWN : Gap.Kind.OPEN, site.method(), null, null,
                                Set.of(AVal.Unknown.of(AVal.Cause.NO_CALLERS, site.method(), site.method(), -1)));
                    }
                    if (refs.isEmpty()) {
                        continue;
                    }
                    p = new AVal.StoredParam(p.method(), p.index(), List.copyOf(refs));
                }
                objects.resolve(p, hits, gaps, site.method());
            }
            return new Values(local, hits, gaps.list());
        };
    }
}
