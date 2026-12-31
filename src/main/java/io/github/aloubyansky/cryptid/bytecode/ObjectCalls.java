package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;

/**
 * Finds the constants a field holds that a method stores a parameter into, read on objects of known
 * sites: what each object is given ({@link CallResolver#givenTo}), located at the calls choosing it,
 * which it finds among one artifact's interpreted methods, or asks of the artifact they're in
 * ({@link CallResolver#callsAt}).
 */
final class ObjectCalls {

    /**
     * A call, with its method.
     *
     * @param in the calls of the artifact it's in
     */
    private record In(ObjectCalls in, Analyzer.MethodResult method, CallSite call) {

        /** The call's site, for the constants chosen there. */
        Callers.Site site() {
            return Callers.site(method, call, in.artifact, in.prefix);
        }
    }

    private final List<Analyzer.MethodResult> methods;
    // built on first use, each complete before it's published: threads asking about callers share them
    private volatile Map<String, Analyzer.MethodResult> bySignature;
    private volatile Map<Integer, In> byId;

    private final CallResolver program;
    private final ArtifactCoordinates artifact;
    private final String prefix;

    /**
     * Creates the calls among methods.
     *
     * @param methods an artifact's interpreted methods
     * @param program answers for the program's objects, and for other artifacts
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
        final ObjectCalls other = program.callsAt(path(), m -> method(m) != null, site);
        return other == null ? this : other;
    }

    private String path() {
        return prefix.isEmpty() ? "" : prefix.substring(0, prefix.length() - 1);
    }

    /** A call site by its id, with its method. */
    private In call(int id) {
        Map<Integer, In> index = byId;
        if (index == null) {
            index = new HashMap<>();
            for (Analyzer.MethodResult m : methods) {
                for (CallSite cs : m.calls()) {
                    index.put(cs.id(), new In(this, m, cs));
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
        return cs.name().equals("<init>") ? named : program.declared(named);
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
     * Resolves a stored parameter: from what its objects are given, or, for any object, or one that
     * isn't known to be given anything, through all callers of the storing method.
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
        return program.rows(path(), key);
    }

    /**
     * Expands a stored parameter into what its objects are given: the constants, located at the calls
     * choosing them, and, as stored parameters of any object, the parameters of the methods giving
     * them passed on, and the parameter itself for any object, or one given nothing here that may be
     * given it elsewhere; for another method's receiver, the parameter as it is.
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
            final CallResolver.Given given = program.givenTo(p, alloc.site());
            anyObject |= !given(given.values(), alloc, visited, hits, rest) && given.more();
            if (alloc.row()) {
                asRows(hits, from);
            }
        }
        if (anyObject) {
            rest.add(new AVal.StoredParam(p.method(), p.index()));
        }
    }

    /** Expands what an object is given; whether it's given anything by a call. */
    private boolean given(Map<ProgramHeap.Giver, AVal> values, AVal.Alloc alloc, Set<AVal.StoredParam> visited,
            List<Callers.Hit> hits, Set<AVal.StoredParam> rest) {
        boolean found = false;
        for (Map.Entry<ProgramHeap.Giver, AVal> e : values.entrySet()) {
            final String method = e.getKey().method();
            final AVal v = e.getValue();
            if (e.getKey().at() != ProgramHeap.NOT_CHOSEN) {
                final int at = e.getKey().at();
                final In by = at(at).call(at);
                // what the method storing it chooses itself is in the field's value already
                if (by != null) {
                    found = true;
                    final Callers.Site site = by.site();
                    if (site != null) {
                        for (Object c : v.consts()) {
                            hits.add(new Callers.Hit(c, site, null, null, v.completeness() != AVal.Completeness.EXACT));
                        }
                    }
                }
                continue;
            }
            found = true;
            for (AVal.StoredParam sp : v.stored()) {
                expand(sp, visited, hits, rest);
            }
            final In via = alloc.via() < 0 || v.params() == 0 ? null : at(alloc.via()).call(alloc.via());
            if (via != null && called(via.call()).equals(method)) {
                final AVal outer = new AVal(Set.of(), AVal.Completeness.EXACT, v.params(), Set.of(), Set.of())
                        .inCaller(via.call().args());
                final Callers.Site viaAt = outer.consts().isEmpty() ? null : via.site();
                if (viaAt != null) {
                    for (Object c : outer.consts()) {
                        hits.add(new Callers.Hit(c, viaAt, null, null, outer.completeness() != AVal.Completeness.EXACT));
                    }
                }
                params(outer.params(), via.call().method(), rest);
                for (AVal.StoredParam sp : outer.stored()) {
                    expand(sp.outOf(via.call().method()), visited, hits, rest);
                }
            } else {
                params(v.params(), method, rest);
            }
        }
        return found;
    }
}
