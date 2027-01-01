package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Finds the constants a field holds that a method stores a parameter into, read on objects of known
 * sites: what each object is given ({@link CallResolver#givenTo}), located at the calls choosing it
 * ({@link CallResolver#callAt}).
 */
final class ObjectCalls {

    private final CallResolver program;
    private final String artifact;

    /**
     * Follows objects one artifact's methods know.
     *
     * @param program answers for the program's objects
     * @param artifact the artifact's path
     */
    ObjectCalls(CallResolver program, String artifact) {
        this.program = program;
        this.artifact = artifact;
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

    /**
     * Resolves a stored parameter: from what its objects are given, or, for any object, or one that
     * isn't known to be given anything, through all callers of the storing method.
     *
     * @param gaps receives where they're given what isn't known, without a site for a row looked up
     * @param in the method reading the field
     */
    void resolve(AVal.StoredParam p, List<Hit> hits, Gaps gaps, String in) {
        final Set<AVal.StoredParam> visited = new HashSet<>();
        final List<AVal.Ref> rows = new ArrayList<>();
        final List<AVal.Ref> others = new ArrayList<>(p.objects().size());
        for (AVal.Ref o : p.objects()) {
            (o instanceof AVal.Alloc a && a.row() ? rows : others).add(o);
        }
        if (rows.isEmpty()) {
            resolveAll(p, visited, hits, gaps, in);
            return;
        }
        // apart, so that what callers of a method making a row pass is known to be a row's too
        final int from = hits.size();
        resolveAll(new AVal.StoredParam(p.method(), p.index(), List.copyOf(rows)), visited, hits, gaps, in);
        asRows(hits, from);
        if (!others.isEmpty()) {
            resolveAll(new AVal.StoredParam(p.method(), p.index(), List.copyOf(others)), visited, hits, gaps, in);
        }
    }

    private void resolveAll(AVal.StoredParam p, Set<AVal.StoredParam> visited, List<Hit> hits, Gaps gaps, String in) {
        final Set<AVal.StoredParam> rest = new LinkedHashSet<>();
        expand(p, visited, hits, rest, gaps, in);
        for (AVal.StoredParam r : rest) {
            hits.addAll(program.resolveStored(r, gaps));
        }
    }

    /** Marks the values found from an index on as one lookup's. */
    private static void asRows(List<Hit> hits, int from) {
        for (int i = from; i < hits.size(); i++) {
            hits.set(i, hits.get(i).asRow(Lookup.HERE));
        }
    }

    /**
     * What a lookup by a method's parameters may return, where no call says what they are.
     *
     * @param key the lookup's pending key, of the artifact
     * @return all the objects the map holds
     */
    List<AVal.Ref> rows(AVal.PendingKey key) {
        return program.rows(artifact, key);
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
     * @param gaps receives where the objects are given what isn't known, without a site for a row looked up
     * @param in the method reading the field
     */
    void expand(AVal.StoredParam p, Set<AVal.StoredParam> visited, List<Hit> hits, Set<AVal.StoredParam> rest, Gaps gaps,
            String in) {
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
                    expand(new AVal.StoredParam(p.method(), p.index(), rows), visited, hits, rest, gaps, in);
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
            final ObjectSetup given = program.givenTo(p, alloc.site());
            anyObject |= !given(given.values(), alloc, visited, hits, rest, gaps, in) && given.more();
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
            List<Hit> hits, Set<AVal.StoredParam> rest, Gaps gaps, String in) {
        boolean found = false;
        for (Map.Entry<ProgramHeap.Giver, AVal> e : values.entrySet()) {
            final String method = e.getKey().method();
            final AVal v = e.getValue();
            if (e.getKey().at() != ProgramHeap.NOT_CHOSEN) {
                final Call by = program.callAt(e.getKey().at());
                // what the method storing it chooses itself is in the field's value already
                if (by != null) {
                    found = true;
                    final Site site = Site.of(by);
                    if (site != null) {
                        for (Object c : v.consts()) {
                            hits.add(new Hit(c, site, null, null, v.completeness() != AVal.Completeness.EXACT));
                        }
                        gap(v, site, alloc.row(), gaps, in);
                    }
                }
                continue;
            }
            found = true;
            for (AVal.StoredParam sp : v.stored()) {
                expand(sp, visited, hits, rest, gaps, in);
            }
            final Call via = alloc.via() < 0 || v.params() == 0 ? null : program.callAt(alloc.via());
            if (via != null && called(via.call()).equals(method)) {
                final AVal outer = new AVal(Set.of(), AVal.Completeness.EXACT, v.params(), Set.of(), Set.of())
                        .inCaller(via.call().args());
                final Site viaAt = outer.consts().isEmpty() ? null : Site.of(via);
                if (viaAt != null) {
                    for (Object c : outer.consts()) {
                        hits.add(new Hit(c, viaAt, null, null, outer.completeness() != AVal.Completeness.EXACT));
                    }
                }
                final Site at = outer.mayBeUnknown() ? Site.of(via) : null;
                if (at != null) {
                    gap(outer, at, alloc.row(), gaps, in);
                }
                params(outer.params(), via.call().method(), rest);
                for (AVal.StoredParam sp : outer.stored()) {
                    expand(sp.outOf(via.call().method()), visited, hits, rest, gaps, in);
                }
            } else {
                params(v.params(), method, rest);
            }
        }
        return found;
    }

    /**
     * Adds that what a call gives an object isn't known, or not all of it: at the call, or, for a row
     * looked up, at the lookup, as its names are alternatives of one use.
     */
    private static void gap(AVal v, Site at, boolean row, Gaps gaps, String in) {
        if (!v.mayBeUnknown()) {
            return;
        }
        // a row's names are said where it's made, so nothing at the lookup could be said to be open
        final Gap.Kind kind = v.completeness() == AVal.Completeness.TOO_MANY ? Gap.Kind.TOO_MANY
                : row || v.consts().isEmpty() ? Gap.Kind.UNKNOWN : Gap.Kind.OPEN;
        gaps.add(kind, row ? in : at.callerMethod(), row ? null : at, null, v.causes());
    }
}
