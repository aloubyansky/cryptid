package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;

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
     * What is known where an answer may be incomplete: at the call, or at a caller's site passing
     * the value ({@link Gap#at()}); why is the gap's causes.
     */
    enum Kind {
        /** More constants than are tracked. */
        TOO_MANY,
        /** Constants or sources, and something else besides: the causes say what. */
        OPEN,
        /**
         * Nothing: no constants, nothing to ask callers; e.g. a value computed at runtime, or a
         * method nothing analyzed calls, {@link AVal.Cause#NO_CALLERS}.
         */
        UNKNOWN
    }

    /**
     * Where an answer may be incomplete.
     *
     * @param kind why
     * @param method the method where it is: the call's method, a caller passing an open or unknown
     *        value, a method without callers
     * @param at the site the value is reported at there: {@code null} for the call itself, the
     *        caller's site passing the value, or, for a method without callers, the site in it passing
     *        the value on, {@code null} if it's the call's method
     * @param route the calls from {@code at} down to the call itself, see {@link Callers.Hit#route}
     * @param causes why the value there may be something nothing is known about, see {@link
     *        AVal#causes()}: a method without callers is one, {@link AVal.Cause#NO_CALLERS}
     */
    record Gap(Kind kind, String method, Callers.Site at, Callers.Route route, Set<AVal.Unknown> causes) {

        /** The order gaps are listed in, independent of the order they were found in. */
        static final Comparator<Gap> ORDER = Comparator.comparing(Gap::kind)
                .thenComparing(Gap::method)
                .thenComparing(Gap::at, Comparator.nullsFirst(Callers.SITE_ORDER));

        /**
         * Whether nothing is known there about the value: chosen entirely at runtime as far as the
         * analyzed code shows, or by code outside it.
         *
         * @return {@code true} for {@link Kind#UNKNOWN}
         */
        public boolean unresolved() {
            return kind == Kind.UNKNOWN;
        }
    }

    /**
     * The values of an argument.
     *
     * @param local the constants chosen in the call's method
     * @param fromCallers the constants passed in by callers, each with the call site passing it, in
     *        a stable order
     * @param gaps where the answer may be incomplete, in {@link Gap#ORDER}; empty if the constants
     *        found are all the value may be, as far as followed
     */
    record Values(Set<Object> local, List<Callers.Hit> fromCallers, List<Gap> gaps) {

        /**
         * Whether the value at the call itself may be other than its constants and sources.
         *
         * @return {@code true} if it has an {@link Kind#OPEN} gap at the call
         */
        public boolean openAtCall() {
            for (Gap g : gaps) {
                if (g.kind() == Kind.OPEN && g.at() == null) {
                    return true;
                }
            }
            return false;
        }
    }

    /** Collects the gaps of an answer, each once, with the causes found for it. */
    final class Gaps {
        private record Key(Kind kind, String method, Callers.Site at) {
        }

        private final Map<Key, Gap> found = new LinkedHashMap<>();

        /**
         * Adds a gap.
         *
         * @param kind why
         * @param method the method where it is
         * @param at the site the value is reported at there, {@code null} for the call itself
         * @param route the calls from there down to the call itself, or {@code null}; the first
         *        known is kept
         * @param causes why the value there may be something nothing is known about
         */
        void add(Kind kind, String method, Callers.Site at, Callers.Route route, Set<AVal.Unknown> causes) {
            found.merge(new Key(kind, method, at), new Gap(kind, method, at, route, causes), (a, b) -> new Gap(kind, method, at,
                    a.route() == null ? b.route() : a.route(), AVal.causes(a.causes(), b.causes())));
        }

        List<Gap> list() {
            final List<Gap> gaps = new ArrayList<>(found.values());
            gaps.sort(Gap.ORDER);
            return List.copyOf(gaps);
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
        final ObjectCalls objects = new ObjectCalls(methods, callers, artifact, prefix);
        return (site, index) -> {
            final AVal value = callers == null ? site.args()[index] : callers.given(site, index);
            final Gaps gaps = new Gaps();
            final List<Callers.Hit> hits = new ArrayList<>();
            if (value.consts().isEmpty() && value.params() == 0 && value.stored().isEmpty() && !value.anyConst()) {
                // nothing known here, unless it's put together from what callers pass
                final Callers.Selected computed = callers == null || value.selectors() == 0 ? null
                        : callers.select(site.method(), value.selectors(), value.consts(), true, site, index, path(prefix));
                if (computed != null) {
                    hits.addAll(computed.atCallers());
                }
                if (hits.isEmpty() || !computed.all()) {
                    gaps.add(Kind.UNKNOWN, site.method(), null, null, value.causes());
                }
            } else if (value.completeness() != AVal.Completeness.EXACT) {
                gaps.add(value.anyConst() ? Kind.TOO_MANY : Kind.OPEN, site.method(), null, null, value.causes());
            }
            if (callers == null) {
                return new Values(value.consts(), List.of(), gaps.list());
            }
            Set<Object> local = value.consts();
            if (value.selectors() != 0 && !local.isEmpty()) {
                // constants selected by the method's parameters: chosen where the callers choose those
                final Callers.Selected selected = callers.select(site.method(), value.selectors(), local,
                        value.completeness() != AVal.Completeness.EXACT, site, index, path(prefix));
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
                        gaps.add(p.objects().size() > 1 || !value.consts().isEmpty() ? Kind.OPEN : Kind.UNKNOWN,
                                site.method(), null, null, Set.of(HeapView.UNRESOLVED_KEY));
                    }
                    refs.addAll(rows);
                }
                if (refs.isEmpty()) {
                    continue;
                }
                if (refs.remove(AVal.RECEIVER)) {
                    final List<Callers.Hit> onReceiver = callers.resolveOnReceiver(site.method(),
                            new AVal.StoredParam(p.method(), p.index(), List.of(AVal.RECEIVER)));
                    hits.addAll(onReceiver);
                    if (onReceiver.isEmpty() && callers.callsReaching(site.method()).isEmpty()) {
                        // a library's method its users call on an object it hands out: chosen there
                        gaps.add(value.consts().isEmpty() ? Kind.UNKNOWN : Kind.OPEN, site.method(), null, null,
                                Set.of(AVal.Unknown.of(AVal.Cause.NO_CALLERS, site.method(), site.method(), -1)));
                    }
                    if (refs.isEmpty()) {
                        continue;
                    }
                    p = new AVal.StoredParam(p.method(), p.index(), List.copyOf(refs));
                }
                objects.resolve(p, callers, new HashSet<>(), hits);
            }
            return new Values(local, hits, gaps.list());
        };
    }

    /** An artifact's path, from its files' prefix. */
    private static String path(String prefix) {
        return prefix.isEmpty() ? "" : prefix.substring(0, prefix.length() - 1);
    }
}
