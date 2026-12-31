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
 * its calls are asked of that artifact ({@link CallResolver#callsAt}).
 */
final class ObjectCalls {

    /**
     * A call, with its method.
     *
     * @param in the calls of the artifact it's in
     */
    private record On(ObjectCalls in, Analyzer.MethodResult method, CallSite call) {

        /** The call's site, for the constants chosen there. */
        Callers.Site site() {
            return Callers.site(method, call, in.artifact, in.prefix);
        }
    }

    private final List<Analyzer.MethodResult> methods;
    // built on first use, each complete before it's published: threads asking about callers share them
    private volatile Map<Integer, List<On>> byObject;
    private volatile Map<String, Analyzer.MethodResult> bySignature;
    private volatile Map<Integer, On> byId;

    private final CallResolver program;
    private final ArtifactCoordinates artifact;
    private final String prefix;

    /**
     * Creates the calls among methods.
     *
     * @param methods an artifact's interpreted methods
     * @param program answers for other artifacts, {@code null} for methods alone
     * @param artifact the artifact, or {@code null}
     * @param prefix the artifact's path followed by {@code /}, or empty
     */
    ObjectCalls(List<Analyzer.MethodResult> methods, CallResolver program, ArtifactCoordinates artifact, String prefix) {
        this.methods = methods;
        this.program = program;
        this.artifact = artifact;
        this.prefix = prefix;
    }

    /** The calls of the artifact a site is in: these, or, for a site in a method not among these, all known. */
    private ObjectCalls at(int site) {
        final ObjectCalls other = program == null ? null : program.callsAt(path(), m -> method(m) != null, site);
        return other == null ? this : other;
    }

    private String path() {
        return prefix.isEmpty() ? "" : prefix.substring(0, prefix.length() - 1);
    }

    private List<On> on(int object) {
        Map<Integer, List<On>> index = byObject;
        if (index == null) {
            index = new HashMap<>();
            for (Analyzer.MethodResult m : methods) {
                for (CallSite cs : m.calls()) {
                    if (cs.name().equals("<init>")) {
                        if (cs.created() >= 0) {
                            index.computeIfAbsent(cs.created(), k -> new ArrayList<>()).add(new On(this, m, cs));
                        }
                    } else {
                        for (AVal.Ref o : cs.receiver().objects()) {
                            if (o instanceof AVal.Created c) {
                                index.computeIfAbsent(c.site(), k -> new ArrayList<>()).add(new On(this, m, cs));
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
                    index.put(cs.id(), new On(this, m, cs));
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

    /** The method a call names, as the class declaring it has it, e.g. a setter called on a subclass. */
    private String called(CallSite cs) {
        final String named = cs.owner() + "." + cs.name() + cs.descriptor();
        return program == null || cs.name().equals("<init>") ? named : program.declared(named);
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
        final String called = called(cs);
        if (called.equals(storing)) {
            return index < cs.args().length ? List.of(new Stored(cs.args()[index], on)) : List.of();
        }
        if (!visited.add(called)) {
            return List.of();
        }
        ObjectCalls in = on.in();
        Analyzer.MethodResult callee = in.method(called);
        if (callee == null && program != null) {
            // of another artifact, e.g. a library's constructor delegating to the one storing the parameter
            in = program.callsOf(in.path(), called);
            callee = in == null ? null : in.method(called);
        }
        if (callee == null) {
            return List.of();
        }
        final List<Stored> result = new ArrayList<>();
        for (CallSite inner : callee.calls()) {
            if (!inner.receiver().mayBeThis() || inner.receiver().hasCreated() || inner.receiver().params() != 0) {
                continue;
            }
            for (Stored s : stored(new On(in, callee, inner), storing, index, visited)) {
                final AVal v = s.value();
                if (!v.consts().isEmpty()) {
                    // without a call argument choosing them, they'd be lost if located at the outer call
                    result.add(
                            new Stored(new AVal(v.consts(), v.completeness(), 0, Set.of(), Set.of(), 0, v.causes()), s.at()));
                    if (v.params() == 0 && v.stored().isEmpty()) {
                        continue;
                    }
                }
                result.add(new Stored(new AVal(Set.of(), v.completeness(), v.params(), outOf(callee.method(), v.stored()),
                        v.objects(), v.selectors(), v.causes()).inCaller(cs.args()), on));
            }
        }
        return result;
    }

    private static Set<AVal.StoredParam> outOf(String method, Set<AVal.StoredParam> stored) {
        if (stored.stream().noneMatch(p -> p.objects().contains(AVal.RECEIVER))) {
            return stored;
        }
        final List<AVal.StoredParam> result = new ArrayList<>(stored.size());
        for (AVal.StoredParam p : stored) {
            result.add(p.outOf(method));
        }
        return AVal.ordered(result);
    }

    /**
     * Resolves a stored parameter: through the calls of its objects to the storing method, or,
     * for any object or objects without such calls here, through all callers of that method.
     */
    void resolve(AVal.StoredParam p, CallResolver callers, Set<AVal.StoredParam> visited, List<Callers.Hit> hits) {
        final List<AVal.Ref> rows = new ArrayList<>();
        final List<AVal.Ref> others = new ArrayList<>(p.objects().size());
        for (AVal.Ref o : p.objects()) {
            (o instanceof AVal.Alloc a && a.row() ? rows : others).add(o);
        }
        if (rows.isEmpty()) {
            resolveAll(p, callers, visited, hits);
            return;
        }
        // apart, so that what callers of a method making a row pass is known to be a row's too
        final int from = hits.size();
        resolveAll(new AVal.StoredParam(p.method(), p.index(), List.copyOf(rows)), callers, visited, hits);
        asRows(hits, from);
        if (!others.isEmpty()) {
            resolveAll(new AVal.StoredParam(p.method(), p.index(), List.copyOf(others)), callers, visited, hits);
        }
    }

    private void resolveAll(AVal.StoredParam p, CallResolver callers, Set<AVal.StoredParam> visited,
            List<Callers.Hit> hits) {
        final Set<AVal.StoredParam> rest = new LinkedHashSet<>();
        expand(p, visited, hits, rest);
        for (AVal.StoredParam r : rest) {
            hits.addAll(callers.resolveStored(r));
        }
    }

    /** Marks the values found from an index on as one lookup's. */
    private static void asRows(List<Callers.Hit> hits, int from) {
        for (int i = from; i < hits.size(); i++) {
            hits.set(i, hits.get(i).asRow(Callers.Lookup.HERE));
        }
    }

    /**
     * What a lookup by a method's parameters may return, where no call says what they are.
     *
     * @param key the lookup's pending key, of these calls' artifact
     * @return all the objects the map holds
     */
    List<AVal.Ref> rows(AVal.PendingKey key) {
        return program == null ? List.of() : program.rows(path(), key);
    }

    /**
     * Expands a stored parameter through the calls of its objects to the storing method: the
     * constants passed there, located at those calls, and, as stored parameters of any object, the
     * parameters of the calling methods passed on, and the parameter itself for any object or
     * objects such a call elsewhere may be on; for another method's receiver, the parameter as it is.
     * A lookup keyed by a parameter, which no call resolved, gives all its map holds.
     *
     * @param hits the constants found
     * @param rest the stored parameters left to resolve through all callers of their methods
     */
    void expand(AVal.StoredParam p, Set<AVal.StoredParam> visited, List<Callers.Hit> hits, Set<AVal.StoredParam> rest) {
        if (!visited.add(p)) {
            return;
        }
        boolean anyObject = p.anyObject();
        for (AVal.Ref ref : p.objects()) {
            if (ref == AVal.ANY_OBJECT) {
                continue;
            }
            if (ref instanceof AVal.PendingKey k) {
                // a lookup keyed by a parameter of the method, which no call here resolved
                final List<AVal.Ref> rows = rows(k);
                if (!rows.isEmpty()) {
                    expand(new AVal.StoredParam(p.method(), p.index(), rows), visited, hits, rest);
                }
                continue;
            }
            if (ref instanceof AVal.ThisOf) {
                // which objects a method runs on is known by class only
                rest.add(new AVal.StoredParam(p.method(), p.index(), List.of(ref)));
                continue;
            }
            if (!(ref instanceof AVal.Alloc alloc)) {
                // the receiver of the reading method: its callers' objects aren't known here
                anyObject = true;
                continue;
            }
            final int from = hits.size();
            final ObjectCalls there = at(alloc.site());
            anyObject |= !there.expand(p, alloc, visited, hits, rest) && there.mayStoreElsewhere(p, alloc);
            if (alloc.row()) {
                asRows(hits, from);
            }
        }
        if (anyObject) {
            rest.add(new AVal.StoredParam(p.method(), p.index()));
        }
    }

    /**
     * Whether a method storing a parameter, which no call here runs on an object, may run on it by
     * another call: a constructor only if one the object's runs isn't known, as an object is
     * constructed once; a setter if a call to it in the program may be on the object, e.g. one it's
     * passed to. Without this, a value set in one object, e.g. a pair, would be one of all others.
     */
    private boolean mayStoreElsewhere(AVal.StoredParam p, AVal.Alloc alloc) {
        final String storing = p.method();
        if (storing.contains(".<init>(")) {
            boolean constructed = false;
            for (On on : on(alloc.site())) {
                if (on.call().name().equals("<init>")) {
                    constructed = true;
                    if (!constructorsKnown(on, new HashSet<>())) {
                        return true;
                    }
                }
            }
            return !constructed;
        }
        if (program == null) {
            return true;
        }
        final AVal.StoredParam onReceiver = new AVal.StoredParam(storing, p.index(), List.of(AVal.RECEIVER));
        for (Callers.Call c : program.callsReaching(storing)) {
            if (c.analyzer() == null || mayBe(alloc, c.analyzer().onReceiver(onReceiver, c.call(), c.caller().method()))) {
                return true;
            }
        }
        return false;
    }

    /** Whether an object may be among those a call's receiver is, given as a parameter stored on them. */
    private static boolean mayBe(AVal.Alloc alloc, Set<AVal.StoredParam> onReceiver) {
        // none: what the receiver is comes from code that isn't followed
        boolean known = false;
        for (AVal.StoredParam p : onReceiver) {
            for (AVal.Ref o : p.objects()) {
                if (!(o instanceof AVal.Alloc a) || a.site() == alloc.site()) {
                    return true;
                }
                known = true;
            }
        }
        return !known;
    }

    /** Whether the constructors a constructor call runs, by {@code this(...)} and {@code super(...)}, are all known. */
    private boolean constructorsKnown(On on, Set<String> visited) {
        final String called = called(on.call());
        if (on.call().owner().startsWith("java/") || !visited.add(called)) {
            return true;
        }
        ObjectCalls in = on.in();
        Analyzer.MethodResult callee = in.method(called);
        if (callee == null && program != null) {
            in = program.callsOf(in.path(), called);
            callee = in == null ? null : in.method(called);
        }
        if (callee == null) {
            return false;
        }
        for (CallSite inner : callee.calls()) {
            if (inner.name().equals("<init>") && inner.created() < 0
                    && !constructorsKnown(new On(in, callee, inner), visited)) {
                return false;
            }
        }
        return true;
    }

    /** Expands a stored parameter through the calls here on one object; whether any stores it. */
    private boolean expand(AVal.StoredParam p, AVal.Alloc alloc, Set<AVal.StoredParam> visited, List<Callers.Hit> hits,
            Set<AVal.StoredParam> rest) {
        boolean found = false;
        for (On on : on(alloc.site())) {
            final CallSite cs = on.call();
            for (Stored s : stored(on, p.method(), p.index(), new HashSet<>())) {
                found = true;
                final AVal arg = s.value();
                final Callers.Site at = arg.consts().isEmpty() ? null : s.at().site();
                if (at != null) {
                    for (Object c : arg.consts()) {
                        hits.add(new Callers.Hit(c, at, null, null, arg.completeness() != AVal.Completeness.EXACT));
                    }
                }
                for (AVal.StoredParam sp : arg.stored()) {
                    expand(sp.outOf(s.at().method().method()), visited, hits, rest);
                }
                // the objects one call to the method creating them returned, e.g. a factory's: its
                // parameters are that call's arguments, chosen there
                final On via = alloc.via() < 0 || arg.params() == 0 ? null
                        : at(alloc.via()).call(alloc.via());
                if (via != null && called(via.call()).equals(on.method().method())) {
                    final AVal outer = new AVal(Set.of(), AVal.Completeness.EXACT, arg.params(), Set.of(), Set.of())
                            .inCaller(via.call().args());
                    final Callers.Site viaAt = outer.consts().isEmpty() ? null : via.site();
                    if (viaAt != null) {
                        for (Object c : outer.consts()) {
                            hits.add(
                                    new Callers.Hit(c, viaAt, null, null, outer.completeness() != AVal.Completeness.EXACT));
                        }
                    }
                    params(outer.params(), via.call().method(), rest);
                    for (AVal.StoredParam sp : outer.stored()) {
                        expand(sp.outOf(via.call().method()), visited, hits, rest);
                    }
                } else {
                    params(arg.params(), cs.method(), rest);
                }
            }
        }
        return found;
    }
}
