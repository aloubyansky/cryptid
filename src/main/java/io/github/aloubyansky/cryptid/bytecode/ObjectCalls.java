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
 * constants those calls pass, located there. An object created in another artifact is set up there:
 * its calls are asked of that artifact ({@link CallResolver#createdIn}).
 */
final class ObjectCalls {

    private record On(Analyzer.MethodResult method, CallSite call) {
    }

    private final List<Analyzer.MethodResult> methods;
    // built on first use, each complete before it's published: threads asking about callers share them
    private volatile Map<Integer, List<On>> byObject;
    private volatile Map<String, Analyzer.MethodResult> bySignature;
    private volatile Map<Integer, On> byId;

    private final CallResolver program;
    private final String path;

    /**
     * Creates the calls among methods.
     *
     * @param methods an artifact's interpreted methods
     * @param program answers for the objects other artifacts create, {@code null} for methods alone
     * @param path the artifact's path, empty if not known
     */
    ObjectCalls(List<Analyzer.MethodResult> methods, CallResolver program, String path) {
        this.methods = methods;
        this.program = program;
        this.path = path;
    }

    /**
     * The calls on objects in the artifact creating them.
     *
     * @param calls the calls
     * @param artifact the artifact
     * @param prefix its path followed by {@code /}
     */
    record Home(ObjectCalls calls, ArtifactCoordinates artifact, String prefix) {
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
     * A value a call gives the storing method for its parameter.
     *
     * @param value the value, in the terms of the method making the call
     * @param at the call choosing its constants
     */
    private record Stored(AVal value, On at) {
    }

    /**
     * The values a call on an object gives the storing method's parameter, also through calls the
     * called method makes on its own receiver, e.g. a constructor delegating to another with
     * {@code this(...)}. Constants such a call passes itself, e.g. {@code super("SHA-256")}, are
     * chosen there; what it passes on, at the outer call.
     *
     * @param on the call
     * @param storing the storing method
     * @param index its parameter
     * @return the values, one or two for each call to the storing method reached; empty if none is
     */
    private List<Stored> stored(On on, String storing, int index, Set<String> visited) {
        final CallSite cs = on.call();
        final String called = signature(cs);
        if (called.equals(storing)) {
            return index < cs.args().length ? List.of(new Stored(cs.args()[index], on)) : List.of();
        }
        final Analyzer.MethodResult callee = method(called);
        if (callee == null || !visited.add(called)) {
            return List.of();
        }
        final List<Stored> result = new ArrayList<>();
        for (CallSite inner : callee.calls()) {
            if (!inner.receiver().mayBeThis() || inner.receiver().hasCreated() || inner.receiver().params() != 0) {
                continue;
            }
            for (Stored s : stored(new On(callee, inner), storing, index, visited)) {
                final AVal v = s.value();
                if (!v.consts().isEmpty()) {
                    // without a call argument choosing them, they'd be lost if located at the outer call
                    result.add(
                            new Stored(new AVal(v.consts(), v.completeness(), 0, Set.of(), Set.of(), 0, v.causes()), s.at()));
                    if (v.params() == 0 && v.stored().isEmpty()) {
                        continue;
                    }
                }
                result.add(new Stored(new AVal(Set.of(), v.completeness(), v.params(), v.stored(), v.objects(), v.selectors(),
                        v.causes()).inCaller(cs.args()), on));
            }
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
            final Home home = program == null ? null : program.createdIn(path, alloc);
            anyObject |= !(home == null ? expand(p, alloc, artifact, prefix, visited, hits, rest)
                    : home.calls().expand(p, alloc, home.artifact(), home.prefix(), visited, hits, rest));
        }
        if (anyObject) {
            rest.add(new AVal.StoredParam(p.method(), p.index()));
        }
    }

    /** Expands a stored parameter through the calls here on one object; whether any stores it. */
    private boolean expand(AVal.StoredParam p, AVal.Alloc alloc, ArtifactCoordinates artifact, String prefix,
            Set<AVal.StoredParam> visited, List<Callers.Hit> hits, Set<AVal.StoredParam> rest) {
        boolean found = false;
        for (On on : on(alloc.site())) {
            final CallSite cs = on.call();
            for (Stored s : stored(on, p.method(), p.index(), new HashSet<>())) {
                found = true;
                final AVal arg = s.value();
                final Callers.Site at = arg.consts().isEmpty() ? null
                        : Callers.site(s.at().method(), s.at().call(), artifact, prefix);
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
        return found;
    }
}
