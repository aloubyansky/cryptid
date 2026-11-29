package io.github.aloubyansky.cryptid.bytecode;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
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
            // a field set from a parameter, e.g. a constructor's: from the calls that set it
            for (AVal.StoredParam p : value.stored()) {
                objects.resolve(p, callers, artifact, prefix, new HashSet<>(), hits);
            }
            return new Values(value.consts(), hits, gap);
        };
    }

    /** The calls on each object among analyzed methods: its constructor call, and calls on it as receiver. */
    final class ObjectCalls {

        private record On(Analyzer.MethodResult method, CallSite call) {}

        private final List<Analyzer.MethodResult> methods;
        private Map<Integer, List<On>> byObject;
        private Map<String, Analyzer.MethodResult> bySignature;

        ObjectCalls(List<Analyzer.MethodResult> methods) {
            this.methods = methods;
        }

        private List<On> on(int object) {
            if (byObject == null) {
                byObject = new HashMap<>();
                for (Analyzer.MethodResult m : methods) {
                    for (CallSite cs : m.calls()) {
                        if (cs.name().equals("<init>")) {
                            if (cs.created() >= 0) {
                                byObject.computeIfAbsent(cs.created(), k -> new ArrayList<>()).add(new On(m, cs));
                            }
                        } else {
                            for (int o : cs.receiver().origins()) {
                                byObject.computeIfAbsent(o, k -> new ArrayList<>()).add(new On(m, cs));
                            }
                        }
                    }
                }
            }
            return byObject.getOrDefault(object, List.of());
        }

        private Analyzer.MethodResult method(String signature) {
            if (bySignature == null) {
                bySignature = new HashMap<>();
                for (Analyzer.MethodResult m : methods) {
                    bySignature.putIfAbsent(m.method(), m);
                }
            }
            return bySignature.get(signature);
        }

        /**
         * The arguments a call on an object passes to the storing method, also through calls the
         * called method makes on its own receiver, e.g. a constructor delegating to another with
         * {@code this(...)}: in the terms of the method making the outer call.
         *
         * @param args the call's arguments, in those terms
         * @return the arguments of each call to the storing method reached, in those terms
         */
        private List<AVal[]> storingCalls(CallSite cs, AVal[] args, String storing, Set<String> visited) {
            if ((cs.owner() + "." + cs.name() + cs.descriptor()).equals(storing)) {
                return List.<AVal[]>of(args);
            }
            final Analyzer.MethodResult callee = method(cs.owner() + "." + cs.name() + cs.descriptor());
            if (callee == null || !visited.add(callee.method())) {
                return List.of();
            }
            final List<AVal[]> result = new ArrayList<>();
            for (CallSite inner : callee.calls()) {
                if (!inner.receiver().self() || !inner.receiver().origins().isEmpty() || inner.receiver().params() != 0) {
                    continue;
                }
                final AVal[] outer = new AVal[inner.args().length];
                for (int k = 0; k < outer.length; k++) {
                    outer[k] = inTermsOf(inner.args()[k], args);
                }
                result.addAll(storingCalls(inner, outer, storing, visited));
            }
            return result;
        }

        /** A callee's value in the caller's terms: its parameters replaced with the call's arguments. */
        private static AVal inTermsOf(AVal v, AVal[] args) {
            AVal result = new AVal(v.consts(), v.anyConst(), 0, v.stored(), Set.of(), v.wide());
            for (int k = 0; k < AVal.MAX_PARAMS && k < args.length; k++) {
                if ((v.params() & (1L << k)) != 0) {
                    result = result.merge(new AVal(args[k].consts(), args[k].anyConst(), args[k].params(), args[k].stored(),
                            Set.of(), v.wide()));
                }
            }
            return result;
        }

        /**
         * Resolves a stored parameter: through the calls of its objects to the storing method, or,
         * for any object or objects without such calls here, through all callers of that method.
         */
        void resolve(AVal.StoredParam p, CallResolver callers, ArtifactCoordinates artifact, String prefix,
                Set<String> visited, List<Callers.Hit> hits) {
            final Set<AVal.StoredParam> rest = new LinkedHashSet<>();
            expand(p, artifact, prefix, visited, hits, rest);
            for (AVal.StoredParam r : rest) {
                hits.addAll(callers.resolve(r.method(), 1L << r.index()));
            }
        }

        /**
         * Expands a stored parameter through the calls of its objects to the storing method: the
         * constants passed there, located at those calls, and, as untagged stored parameters, the
         * parameters of the calling methods passed on, and the parameter itself for any object or
         * objects without such calls here. A lookup keyed by a parameter, which no call resolved,
         * adds nothing.
         *
         * @param hits the constants found
         * @param rest the stored parameters left to resolve through all callers of their methods
         */
        void expand(AVal.StoredParam p, ArtifactCoordinates artifact, String prefix, Set<String> visited,
                List<Callers.Hit> hits, Set<AVal.StoredParam> rest) {
            if (!visited.add(p.toString())) {
                return;
            }
            boolean anyObject = p.objects().isEmpty();
            for (int o : p.objects()) {
                if (o < AVal.RECEIVER) {
                    continue;
                }
                boolean found = false;
                for (On on : on(o)) {
                    final CallSite cs = on.call();
                    for (AVal[] args : storingCalls(cs, cs.args(), p.method(), new HashSet<>())) {
                        if (p.index() >= args.length) {
                            continue;
                        }
                        found = true;
                        final AVal arg = args[p.index()];
                        // chosen at the call on the object, also where a constructor it calls passes it on
                        final Callers.Site at = arg.consts().isEmpty() ? null : Callers.site(on.method(), cs, artifact, prefix);
                        if (at != null) {
                            for (Object c : arg.consts()) {
                                hits.add(new Callers.Hit(c, at));
                            }
                        }
                        for (int k = 0; k < AVal.MAX_PARAMS; k++) {
                            if ((arg.params() & (1L << k)) != 0) {
                                rest.add(new AVal.StoredParam(cs.method(), k));
                            }
                        }
                        for (AVal.StoredParam sp : arg.stored()) {
                            expand(sp, artifact, prefix, visited, hits, rest);
                        }
                    }
                }
                anyObject |= !found;
            }
            if (anyObject) {
                rest.add(new AVal.StoredParam(p.method(), p.index()));
            }
        }
    }
}
