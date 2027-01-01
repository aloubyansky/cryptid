package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.aloubyansky.cryptid.program.Calls;

/**
 * Resolving the values of a method's parameters from its callers: the call sites passing them,
 * and the walk up the callers. When a crypto API argument comes from a parameter of the enclosing
 * method, a caller passing a constant yields that constant, located at the caller's call site; a
 * caller passing its own parameter, or a field stored from one, is followed further up. This is
 * what sonar-cryptography's hooks did within one scan.
 *
 * <p>
 * Calls are matched by the method they invoke, resolved to its declaring class. Calls through a
 * supertype reach its overrides: resolving {@code C.m} also takes the calls to {@code T.m} for
 * every supertype {@code T} of {@code C} declaring {@code m}, interfaces included. This
 * over-approximates, since such a call may dispatch to another implementation.
 *
 * <p>
 * Where the call sites come from is up to the {@link CallResolver}: {@link DemandCallIndex}
 * finds them through the call graph.
 */
public final class Callers {

    private Callers() {
    }

    /**
     * Resolves a field read on {@code this} (see {@link CallResolver#resolveOnReceiver}): what the objects the method is called
     * on
     * are given, and where these aren't known, or known to be given nothing, what every call storing the field gives it.
     *
     * @param program which calls may run a method
     * @param callers resolves what the objects are given
     * @param objects the objects the method is called on, see {@link MethodInputResolver#objectsOfThis}
     * @param method the method reading the field
     * @param stored its stored parameter, tagged with the receiver
     * @param gaps receives where the objects are given what isn't known
     * @return the constants found, each with the call site choosing it
     */
    static List<Hit> resolveOnThis(Calls program, CallResolver callers, Map<String, Set<AVal.Alloc>> objects, String method,
            AVal.StoredParam stored, Gaps gaps) {
        final AVal.StoredParam ofThis = stored.outOf(method);
        if (objects == null) {
            return everyStoring(program, callers, method, ofThis, gaps);
        }
        final List<Hit> hits = new ArrayList<>();
        final Set<AVal.Ref> sites = new HashSet<>();
        boolean any = false;
        for (Set<AVal.Alloc> of : objects.values()) {
            any |= of.isEmpty();
            sites.addAll(of);
        }
        if (any) {
            hits.addAll(callers.resolveStored(ofThis, gaps));
        }
        if (!sites.isEmpty()) {
            final List<AVal.Ref> refs = new ArrayList<>(sites);
            refs.sort(AVal.REF_ORDER);
            new ObjectFieldResolver(callers).resolve(new AVal.StoredParam(stored.method(), stored.index(), refs), hits, gaps,
                    method);
        }
        return hits.isEmpty() && !objects.isEmpty() ? everyStoring(program, callers, method, ofThis, gaps) : hits;
    }

    /**
     * A field's values from every call storing it. For a method of a class the JCA creates, e.g. a provider's
     * {@code engineGenerateKey}, each value is chosen in the class whose registration would make
     * the JCA create the object, and so is where what it's given isn't known.
     */
    private static List<Hit> everyStoring(Calls program, CallResolver callers, String method, AVal.StoredParam stored,
            Gaps gaps) {
        // Must be for the JCA's only: a value for a class is reported if a provider registers that class for a
        // reached use, and nobody registers e.g. a Runnable, so its values would be lost
        if (!program.jdkMayCall(method) || !program.jcaMayCreate(method)) {
            return callers.resolveStored(stored, gaps);
        }
        final Gaps unknown = new Gaps();
        final List<Hit> found = callers.resolveStored(stored, unknown);
        for (Gap g : unknown.list()) {
            gaps.add(new Gap(g.kind(), g.method(), g.at(), g.chain(), g.causes(), classOf(g.at())));
        }
        final List<Hit> byClass = new ArrayList<>(found.size());
        for (Hit h : found) {
            byClass.add(new Hit(h.value(), h.site(), h.chain(), classOf(h.site()), h.open(), h.row()));
        }
        return byClass;
    }

    private static String classOf(Site site) {
        final String caller = site.callerMethod();
        return caller.substring(0, caller.indexOf('.')).replace('/', '.');
    }

    /**
     * The site of a call, with its fields of objects of known sites expanded through the calls on
     * those objects among the caller's artifact's interpreted methods.
     *
     * @param objects the calls on objects in the caller's artifact, or {@code null} to leave fields
     *        of objects to resolve through all callers of the storing methods
     * @return the site
     */
    static Site site(Call c, ObjectFieldResolver objects) {
        final Site some = Site.of(c);
        // one passing nothing but this, or what values aren't resolved for, calls the method, too
        final Site site = some != null ? some
                : new Site(c, c.prefix() + c.caller().sourceFile(),
                        new Arg[c.call().args.length]);
        for (int p = 0; p < site.args().length; p++) {
            final AVal a = c.call().args[p];
            if (site.args()[p] == null || a.stored().stream().allMatch(AVal.StoredParam::anyObject)) {
                continue;
            }
            final List<Hit> chosen = new ArrayList<>();
            final Set<AVal.StoredParam> rest = new LinkedHashSet<>();
            final Set<AVal.StoredParam> visited = new HashSet<>();
            final Gaps gaps = new Gaps();
            for (AVal.StoredParam sp : a.stored()) {
                objects.expand(sp.outOf(c.caller().method()), visited, chosen, rest, gaps, c.caller().method());
            }
            // nobody else has the site yet
            site.args()[p] = new Arg(
                    new AVal.Passed(a.consts(), a.completeness(), a.params(), AVal.ordered(rest), a.selectors(), a.causes()),
                    List.copyOf(chosen), gaps.list());
        }
        return site;
    }
}
