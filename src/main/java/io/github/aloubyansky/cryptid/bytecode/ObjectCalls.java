package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;

/**
 * The calls on each object among one analysis's methods: its constructor call, and the calls on it
 * as receiver. Expands a field stored from a parameter and read on objects of known sites into the
 * constants those calls pass, located there. The object ids are the analysis's: built over its
 * methods, it answers for its tags only.
 */
final class ObjectCalls {

    private record On(Analyzer.MethodResult method, CallSite call) {
    }

    private final List<Analyzer.MethodResult> methods;
    // built on first use, each complete before it's published: threads asking about callers share them
    private volatile Map<Integer, List<On>> byObject;
    private volatile Map<String, Analyzer.MethodResult> bySignature;
    private volatile Map<Integer, On> byId;

    ObjectCalls(List<Analyzer.MethodResult> methods) {
        this.methods = methods;
    }

    private List<On> on(int object) {
        Map<Integer, List<On>> index = byObject;
        if (index == null) {
            index = new HashMap<>();
            for (Analyzer.MethodResult m : methods) {
                for (CallSite cs : m.calls()) {
                    if (cs.name().equals("<init>")) {
                        if (cs.created() >= 0) {
                            index.computeIfAbsent(cs.created(), k -> new ArrayList<>()).add(new On(m, cs));
                        }
                    } else {
                        for (AVal.Ref o : cs.receiver().objects()) {
                            if (o instanceof AVal.Created c) {
                                index.computeIfAbsent(c.site(), k -> new ArrayList<>()).add(new On(m, cs));
                            }
                        }
                    }
                }
            }
            byObject = index;
        }
        return index.getOrDefault(object, List.of());
    }

    /** A call site by its id, with its method. */
    private On call(int id) {
        Map<Integer, On> index = byId;
        if (index == null) {
            index = new HashMap<>();
            for (Analyzer.MethodResult m : methods) {
                for (CallSite cs : m.calls()) {
                    index.put(cs.id(), new On(m, cs));
                }
            }
            byId = index;
        }
        return index.get(id);
    }

    /** The parameters of a method a value is passed through from, to resolve through its callers. */
    private static void params(long params, String method, Set<AVal.StoredParam> rest) {
        for (int k = 0; k < AVal.MAX_PARAMS; k++) {
            if ((params & (1L << k)) != 0) {
                rest.add(new AVal.StoredParam(method, k));
            }
        }
    }

    private static String signature(CallSite cs) {
        return cs.owner() + "." + cs.name() + cs.descriptor();
    }

    private Analyzer.MethodResult method(String signature) {
        Map<String, Analyzer.MethodResult> index = bySignature;
        if (index == null) {
            index = new HashMap<>();
            for (Analyzer.MethodResult m : methods) {
                index.putIfAbsent(m.method(), m);
            }
            bySignature = index;
        }
        return index.get(signature);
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
            return List.<AVal[]> of(args);
        }
        final Analyzer.MethodResult callee = method(cs.owner() + "." + cs.name() + cs.descriptor());
        if (callee == null || !visited.add(callee.method())) {
            return List.of();
        }
        final List<AVal[]> result = new ArrayList<>();
        for (CallSite inner : callee.calls()) {
            if (!inner.receiver().mayBeThis() || inner.receiver().hasCreated() || inner.receiver().params() != 0) {
                continue;
            }
            final AVal[] outer = new AVal[inner.args().length];
            for (int k = 0; k < outer.length; k++) {
                outer[k] = inner.args()[k].inCaller(args);
            }
            result.addAll(storingCalls(inner, outer, storing, visited));
        }
        return result;
    }

    /**
     * Resolves a stored parameter: through the calls of its objects to the storing method, or,
     * for any object or objects without such calls here, through all callers of that method.
     */
    void resolve(AVal.StoredParam p, CallResolver callers, ArtifactCoordinates artifact, String prefix,
            Set<AVal.StoredParam> visited, List<Callers.Hit> hits) {
        final Set<AVal.StoredParam> rest = new LinkedHashSet<>();
        expand(p, artifact, prefix, visited, hits, rest);
        for (AVal.StoredParam r : rest) {
            hits.addAll(callers.resolveStored(r));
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
    void expand(AVal.StoredParam p, ArtifactCoordinates artifact, String prefix, Set<AVal.StoredParam> visited,
            List<Callers.Hit> hits, Set<AVal.StoredParam> rest) {
        if (!visited.add(p)) {
            return;
        }
        boolean anyObject = p.anyObject();
        for (AVal.Ref ref : p.objects()) {
            if (ref == AVal.ANY_OBJECT) {
                continue;
            }
            if (ref instanceof AVal.PendingKey) {
                // a lookup keyed by a parameter of the method, which no call here resolved: nothing
                continue;
            }
            if (!(ref instanceof AVal.Alloc alloc)) {
                // the receiver of the reading method: its callers' objects aren't known here
                anyObject = true;
                continue;
            }
            boolean found = false;
            for (On on : on(alloc.site())) {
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
                            hits.add(new Callers.Hit(c, at, null, null, arg.completeness() != AVal.Completeness.EXACT));
                        }
                    }
                    for (AVal.StoredParam sp : arg.stored()) {
                        expand(sp, artifact, prefix, visited, hits, rest);
                    }
                    // the objects one call to the method creating them returned, e.g. a factory's: its
                    // parameters are that call's arguments, chosen there
                    final On via = alloc.via() < 0 || arg.params() == 0 ? null : call(alloc.via());
                    if (via != null && signature(via.call()).equals(on.method().method())) {
                        final AVal outer = new AVal(Set.of(), AVal.Completeness.EXACT, arg.params(), Set.of(), Set.of())
                                .inCaller(via.call().args());
                        final Callers.Site viaAt = outer.consts().isEmpty() ? null
                                : Callers.site(via.method(), via.call(), artifact, prefix);
                        if (viaAt != null) {
                            for (Object c : outer.consts()) {
                                hits.add(
                                        new Callers.Hit(c, viaAt, null, null, outer.completeness() != AVal.Completeness.EXACT));
                            }
                        }
                        params(outer.params(), via.call().method(), rest);
                        for (AVal.StoredParam sp : outer.stored()) {
                            expand(sp, artifact, prefix, visited, hits, rest);
                        }
                    } else {
                        params(arg.params(), cs.method(), rest);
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
