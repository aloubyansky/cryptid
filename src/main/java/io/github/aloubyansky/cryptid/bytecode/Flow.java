package io.github.aloubyansky.cryptid.bytecode;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.List;
import java.util.Set;

/**
 * The values an argument of a call may be: the question detection asks of the engine, in place of
 * reading {@link AVal}s and resolving callers itself (see {@code docs/heap-abstraction.md}).
 *
 * <p>An answer keeps apart where a value is chosen: constants in the method of the call are
 * chosen at the call, values passed in by callers, as parameters or as fields stored from
 * parameters, are chosen at the caller passing them, and constants the method's parameters select,
 * e.g. by a {@code switch} on a name, at the callers choosing those parameters, where they're
 * reported. Where the answer may
 * be incomplete is located the same way.
 */
public interface Flow {

    /** Why an answer may be incomplete: the value may be something other than the constants found. */
    enum Kind {
        /** The value at the call, or one a caller passes, may be more constants than are tracked. */
        TOO_MANY,
        /**
         * The value at the call may be other than its constants and sources: a value computed at
         * runtime, {@code null}, an object, or what a limit left out.
         */
        OPEN,
        /** Nothing is known about the value at the call: no constants, nothing to ask callers. */
        UNKNOWN,
        /** A caller passes a value that may be other than its constants and sources. */
        CALLER_OPEN,
        /** A caller passes a value nothing is known about, e.g. one computed at runtime. */
        CALLER_UNKNOWN,
        /**
         * A method the value is passed into has no calls in the analyzed code: it may be called
         * from outside it, e.g. an entry point, a callback, or a library's API.
         */
        NO_CALLERS
    }

    /**
     * Where an answer may be incomplete.
     *
     * @param kind why
     * @param method the method where it is: the call's method, a caller passing an open or unknown
     *     value, a method without callers
     * @param at the site the value is reported at there: {@code null} for the call itself, the
     *     caller's site passing the value, or, for a method without callers, the site in it passing
     *     the value on, {@code null} if it's the call's method
     * @param causes why the value there may be something nothing is known about, see {@link
     *     AVal#causes()}: a method without callers is one, {@link AVal.Cause#NO_CALLERS}
     */
    record Gap(Kind kind, String method, Callers.Site at, Set<AVal.Unknown> causes) {

        /** The order gaps are listed in, independent of the order they were found in. */
        static final Comparator<Gap> ORDER = Comparator.comparing(Gap::kind)
                .thenComparing(Gap::method)
                .thenComparing(Gap::at, Comparator.nullsFirst(Callers.SITE_ORDER));

        /**
         * Whether nothing is known there about the value: chosen entirely at runtime as far as the
         * analyzed code shows, or by code outside it.
         *
         * @return {@code true} for {@link Kind#UNKNOWN}, {@link Kind#CALLER_UNKNOWN} and {@link
         *     Kind#NO_CALLERS}
         */
        public boolean unresolved() {
            return kind == Kind.UNKNOWN || kind == Kind.CALLER_UNKNOWN || kind == Kind.NO_CALLERS;
        }
    }

    /**
     * The values of an argument.
     *
     * @param local the constants chosen in the call's method
     * @param fromCallers the constants passed in by callers, each with the call site passing it, in
     *     a stable order
     * @param gaps where the answer may be incomplete, in {@link Gap#ORDER}; empty if the constants
     *     found are all the value may be, as far as followed
     */
    record Values(Set<Object> local, List<Callers.Hit> fromCallers, List<Gap> gaps) {

        /**
         * Whether the answer has a gap of a kind.
         *
         * @param kind the kind
         * @return {@code true} if it has
         */
        public boolean has(Kind kind) {
            for (Gap g : gaps) {
                if (g.kind() == kind) {
                    return true;
                }
            }
            return false;
        }
    }

    /** Collects the gaps of an answer, each once, with the causes found for it. */
    final class Gaps {
        private record Key(Kind kind, String method, Callers.Site at) {}

        private final Map<Key, Set<AVal.Unknown>> found = new LinkedHashMap<>();

        /**
         * Adds a gap.
         *
         * @param kind why
         * @param method the method where it is
         * @param at the site the value is reported at there, {@code null} for the call itself
         * @param causes why the value there may be something nothing is known about
         */
        void add(Kind kind, String method, Callers.Site at, Set<AVal.Unknown> causes) {
            found.merge(new Key(kind, method, at), causes, AVal::causes);
        }

        List<Gap> list() {
            final List<Gap> gaps = new ArrayList<>(found.size());
            found.forEach((k, c) -> gaps.add(new Gap(k.kind(), k.method(), k.at(), c)));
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
        final ObjectCalls objects = new ObjectCalls(methods);
        return (site, index) -> {
            final AVal value = site.args()[index];
            final Gaps gaps = new Gaps();
            if (value.consts().isEmpty() && value.params() == 0 && value.stored().isEmpty() && !value.anyConst()) {
                // nothing known here, and nothing to ask callers
                gaps.add(Kind.UNKNOWN, site.method(), null, value.causes());
            } else if (value.completeness() != AVal.Completeness.EXACT) {
                gaps.add(value.anyConst() ? Kind.TOO_MANY : Kind.OPEN, site.method(), null, value.causes());
            }
            if (callers == null) {
                return new Values(value.consts(), List.of(), gaps.list());
            }
            final List<Callers.Hit> hits = new ArrayList<>();
            Set<Object> local = value.consts();
            if (value.selectors() != 0 && !local.isEmpty()) {
                // constants selected by the method's parameters: chosen where the callers choose those
                final Callers.Selected selected = callers.select(site.method(), value.selectors(), local,
                        value.completeness() != AVal.Completeness.EXACT, site, index,
                        prefix.isEmpty() ? "" : prefix.substring(0, prefix.length() - 1));
                hits.addAll(selected.atCallers());
                for (Gap g : selected.gaps()) {
                    gaps.add(g.kind(), g.method(), g.at(), g.causes());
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
            return new Values(local, hits, gaps.list());
        };
    }
}
