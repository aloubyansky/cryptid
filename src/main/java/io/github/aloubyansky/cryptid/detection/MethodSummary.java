package io.github.aloubyansky.cryptid.detection;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import io.github.aloubyansky.cryptid.bytecode.Analyzer;
import io.github.aloubyansky.cryptid.bytecode.CallSite;
import io.github.aloubyansky.cryptid.bytecode.MethodSource;
import io.github.aloubyansky.cryptid.detection.CryptoObjectGraph.CryptoApiCall;
import io.github.aloubyansky.cryptid.detection.CryptoObjectGraph.CryptoObject;
import io.github.aloubyansky.cryptid.spec.CryptoApiMatcher;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.ApiSpec;

/**
 * A method's facts for following crypto objects, computed once from its interpretation: what the
 * graph walks instead of the method's call sites.
 *
 * @param method the method's id in its {@link MethodSource}
 * @param result the method's interpretation
 * @param calls its calls to specified APIs, in bytecode order; a call matching several specs once
 *        per spec
 * @param objects its crypto objects, by origin
 * @param parameterEvents parameter index -> the calls to specified APIs invoked on that parameter
 * @param receivers the results of calls returning their receiver -> the receiver's objects, e.g.
 *        the builder {@code setProvider} returns
 * @param returning the ids of the results of its calls to methods of the source matching no spec
 *        -> those calls: the result is what the callee returns
 */
record MethodSummary(int method, Analyzer.MethodResult result, List<CryptoApiCall> calls, Map<Integer, CryptoObject> objects,
        Map<Integer, List<CryptoApiCall>> parameterEvents, Map<Integer, Refs> receivers, Map<Integer, CallSite> returning) {

    /**
     * The objects a value refers to: origins in its method, and the method's parameters.
     *
     * @param origins ids of sites of the method creating the objects
     * @param params the method's parameters, as a bit set
     */
    record Refs(Set<Integer> origins, long params) {
    }

    /**
     * Summarizes a method.
     *
     * @param method the method's id
     * @param source the source it's from, for its calls' targets and the types they're matched with
     * @param matcher the spec matcher
     * @return the summary, or {@code null} if the source can't read the method
     */
    static MethodSummary of(int method, MethodSource source, CryptoApiMatcher matcher) {
        final Analyzer.MethodResult m = source.result(method);
        if (m == null) {
            return null;
        }
        final List<CryptoApiCall> calls = new ArrayList<>();
        final Map<Integer, List<CryptoApiCall>> creations = new TreeMap<>();
        final Map<Integer, List<CryptoApiCall>> events = new TreeMap<>();
        final Map<Integer, List<CryptoApiCall>> parameterEvents = new TreeMap<>();
        final Map<Integer, Refs> returned = new HashMap<>();
        final Map<Integer, CallSite> returning = new HashMap<>();
        for (CallSite cs : m.calls()) {
            final List<ApiSpec> specs = matcher.match(cs, source.types(method));
            // a specified API's result is what its spec says, not what its implementation builds
            if (cs.created() >= 0 && specs.isEmpty() && source.target(method, cs) >= 0) {
                returning.put(cs.created(), cs);
            }
            // calls run in bytecode order, so the receiver's own receivers are known
            final Refs receiver = expand(returned, cs.receiver().createdSites(), cs.receiver().params());
            if (cs.created() >= 0 && specs.stream().anyMatch(ApiSpec::returnsReceiver)) {
                returned.put(cs.created(), receiver);
            }
            for (ApiSpec spec : specs) {
                final CryptoApiCall c = new CryptoApiCall(cs, spec, method);
                calls.add(c);
                if (cs.created() >= 0 && !returned.containsKey(cs.created())) {
                    creations.computeIfAbsent(cs.created(), k -> new ArrayList<>()).add(c);
                }
                for (int origin : receiver.origins()) {
                    // a constructor runs on the object its new allocated: that's its creation, not an event
                    if (origin != cs.created()) {
                        events.computeIfAbsent(origin, k -> new ArrayList<>()).add(c);
                    }
                }
                long params = receiver.params();
                while (params != 0) {
                    final int p = Long.numberOfTrailingZeros(params);
                    params &= params - 1;
                    parameterEvents.computeIfAbsent(p, k -> new ArrayList<>()).add(c);
                }
            }
        }
        final Map<Integer, CryptoObject> objects = new LinkedHashMap<>();
        final Set<Integer> origins = new TreeSet<>(creations.keySet());
        origins.addAll(events.keySet());
        for (int o : origins) {
            objects.put(o, new CryptoObject(method, o, List.copyOf(creations.getOrDefault(o, List.of())),
                    List.copyOf(events.getOrDefault(o, List.of()))));
        }
        return new MethodSummary(method, m, List.copyOf(calls), Collections.unmodifiableMap(objects), parameterEvents,
                returned, returning);
    }

    /** The objects of origins and parameters, with results of calls returning their receiver replaced by it. */
    static Refs expand(Map<Integer, Refs> returned, Set<Integer> origins, long params) {
        if (returned.isEmpty() || origins.stream().noneMatch(returned::containsKey)) {
            return new Refs(origins, params);
        }
        final Set<Integer> result = new TreeSet<>();
        long p = params;
        for (int o : origins) {
            final Refs r = returned.get(o);
            if (r == null) {
                result.add(o);
            } else {
                result.addAll(r.origins());
                p |= r.params();
            }
        }
        return new Refs(result, p);
    }
}
