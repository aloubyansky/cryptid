package io.github.aloubyansky.cryptid.bytecode;

import java.lang.constant.ClassDesc;
import java.lang.constant.MethodTypeDesc;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.Function;

import io.github.aloubyansky.cryptid.program.Calls;
import io.github.aloubyansky.cryptid.program.ClassInfo;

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
     * Resolves a field read on the receiver of a method from its callers (see {@link
     * CallResolver#resolveOnReceiver}); if the objects calls call it on give no value, e.g. they
     * come from a lookup no caller resolves, from every call storing the field. A method nothing
     * calls gives nothing: a library's provision, resolved where a caller elsewhere uses it.
     *
     * @param program which calls may run a method
     * @param callers finds the calls reaching a method, and resolves parameters left over, through all
     *        callers of their methods
     * @param method the method reading the field
     * @param stored its stored parameter, tagged with the receiver
     * @param gaps receives where the objects are given what isn't known
     * @return the constants found, each with the call site choosing it
     */
    static List<Hit> resolveOnReceiver(Calls program, CallResolver callers, String method, AVal.StoredParam stored,
            Gaps gaps) {
        final List<Hit> hits = new ArrayList<>();
        final AVal.StoredParam ofThis = stored.outOf(method);
        if (onReceiver(program, callers, method, stored, ofThis, new HashSet<>(), hits, gaps) && hits.isEmpty()) {
            // calls whose objects give nothing, e.g. a provider a registry hands out, called through
            // its interface: every call storing the field, each value where it's chosen
            return everyStoring(program, callers, method, ofThis, gaps);
        }
        return hits;
    }

    /**
     * Adds the values for the calls' objects; whether a call's objects gave nothing.
     *
     * @param ofThis the stored parameter read on the receiver of the method asked about, which is the
     *        same object all the way up: where a caller doesn't know it, it's still one of that class
     */
    private static boolean onReceiver(Calls program, CallResolver callers, String method, AVal.StoredParam stored,
            AVal.StoredParam ofThis, Set<String> visited, List<Hit> hits, Gaps gaps) {
        // as far up the callers as receivers are passed on: each method once
        if (!visited.add(method + "#" + stored)) {
            return false;
        }
        // a callback only the JDK calls, e.g. a provider's engineGenerateKey, on objects it creates
        // from registrations: every caller of the storing method, until uses are resolved to the
        // registrations that serve them (roadmap: provider resolution)
        final List<Call> calls = callers.callsReaching(method);
        if (calls.isEmpty() && program.jdkMayCall(method)) {
            hits.addAll(everyStoring(program, callers, method, ofThis, gaps));
            return false;
        }
        boolean unknown = false;
        for (Call c : calls) {
            final Set<AVal.StoredParam> inCaller = callers.inCaller(stored, c);
            if (inCaller == null) {
                // the caller's objects aren't known: every caller of the storing method
                hits.addAll(callers.resolveStored(ofThis, gaps));
                continue;
            }
            final int before = hits.size();
            // the caller's own receiver, which its callers answer for: a method nothing calls passing
            // it on is a provision, not objects giving nothing; no answer is objects only opaque calls return
            boolean ownReceiverOnly = !inCaller.isEmpty();
            for (AVal.StoredParam sp : inCaller) {
                if (sp.anyObject()) {
                    // e.g. one a registry hands out: any of the class running the method, not of its siblings
                    ownReceiverOnly = false;
                    hits.addAll(callers.resolveStored(ofThis, gaps));
                    continue;
                }
                final List<AVal.Ref> objects = new ArrayList<>(sp.objects());
                if (objects.remove(AVal.RECEIVER)) {
                    // the caller's own receiver: from its callers
                    unknown |= onReceiver(program, callers, c.caller().method(),
                            new AVal.StoredParam(sp.method(), sp.index(), List.of(AVal.RECEIVER)), ofThis, visited, hits, gaps);
                    if (objects.isEmpty()) {
                        continue;
                    }
                }
                ownReceiverOnly = false;
                new ObjectCalls(callers)
                        .resolve(new AVal.StoredParam(sp.method(), sp.index(), List.copyOf(objects)), hits, gaps, method);
            }
            unknown |= !ownReceiverOnly && hits.size() == before;
        }
        return unknown;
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
            gaps.add(new Gap(g.kind(), g.method(), g.at(), g.route(), g.causes(), classOf(g.at())));
        }
        final List<Hit> byClass = new ArrayList<>(found.size());
        for (Hit h : found) {
            byClass.add(new Hit(h.value(), h.site(), h.route(), classOf(h.site()), h.open(), h.row()));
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
     * @return the site, or {@code null} if no argument is of a type values are resolved for
     */
    static Site site(Call c, ObjectCalls objects) {
        final Site site = Site.of(c);
        if (site == null) {
            return null;
        }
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

    /**
     * Resolves the values of a method's parameters from its callers, given the call sites
     * reaching each method.
     *
     * @param program which calls may run a method
     * @param sitesOf the call sites reaching a method, by its declaring key, in {@link Site#ORDER}
     * @param method the method, {@code owner.name+descriptor}
     * @param params the parameters to resolve, one bit per parameter index
     * @return the constants passed by callers, each with the call site passing it
     */
    static List<Hit> resolve(Calls program, Function<String, List<Site>> sitesOf, String method,
            long params) {
        return resolve(program, sitesOf, method, params, null);
    }

    /**
     * Resolves the values of a method's parameters from its callers, collecting why the answer may
     * be incomplete: a caller passing an open or unknown value, or too many constants, and a method
     * the values are passed into that nothing analyzed calls, each located.
     *
     * @param gaps receives each gap; {@code null} not to collect them
     * @return the constants passed by callers, each with the call site passing it
     */
    static List<Hit> resolve(Calls program, Function<String, List<Site>> sitesOf, String method,
            long params, Gaps gaps) {
        return resolve(program, sitesOf, method, params, null, gaps, new LongAdder(), null);
    }

    /**
     * {@link #resolve(Calls, Function, String, long, Gaps)}, from calls that may be on objects of
     * a class, counting what routes leave out.
     *
     * @param on the class, see {@link CallerWalk#mayBeOn}, or {@code null}
     * @param otherWays incremented for each other way down from a method already walked up from
     * @param computed tells what a caller computes from what it's given, or {@code null}
     */
    static List<Hit> resolve(Calls program, Function<String, List<Site>> sitesOf, String method,
            long params, String on, Gaps gaps, LongAdder otherWays, Computed computed) {
        final CallerWalk walk = new CallerWalk(program, sitesOf, new Values(computed), gaps, otherWays);
        walk.up(method, params, on, null);
        return walk.hits;
    }

    /**
     * Resolves where constants selected by a method's parameters are chosen (see {@link Selected}).
     *
     * @param program which calls may run a method
     * @param sitesOf the call sites reaching a method, by its declaring key, in {@link Site#ORDER}
     * @param method the method, {@code owner.name+descriptor}
     * @param selectors the parameters selecting the constants, one bit per parameter index
     * @param consts the constants
     * @param open whether the value may also be other than the constants
     * @return where they're chosen
     */
    static Selected select(Calls program, Function<String, List<Site>> sitesOf, String method, long selectors,
            Set<Object> consts, boolean open) {
        return select(program, sitesOf, method, selectors, consts, open, null, null);
    }

    /**
     * Resolves where constants selected by a method's parameters are chosen, as {@link
     * #select(Calls, Function, String, long, Set, boolean)} does, each caller passing
     * constants given what they evaluate to.
     *
     * @param consts the constants; none for a value only callers can tell, e.g. a name put together
     *        from what they pass
     * @param evaluation evaluates the value for what a caller gives, or {@code null} for all the
     *        constants at each
     * @param down the calls the value comes down through to the call asked about, {@code null} if it's
     *        that call's own
     * @return where they're chosen
     */
    static Selected select(Calls program, Function<String, List<Site>> sitesOf, String method, long selectors,
            Set<Object> consts, boolean open, Evaluation evaluation, Route down) {
        final long naming = naming(program, method, selectors);
        if (naming == 0) {
            // selected by objects' state, e.g. a message's: chosen where the mapping is
            return Selected.atCallOnly();
        }
        final Gaps gaps = new Gaps();
        final Choices choices = new Choices(consts, open, evaluation);
        final CallerWalk walk = new CallerWalk(program, sitesOf, choices, gaps, new LongAdder());
        walk.up(method, naming, null, down);
        return choices.selected(walk, gaps);
    }

    /**
     * The parameters among some whose value can name a choice: of types a caller can pass a
     * constant of, {@code String}, {@code int} and enums. A choice by an object's state, e.g. a
     * message's, isn't made where the object is passed.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @param params parameters, one bit per index
     * @return those naming a choice
     */
    static long naming(Calls program, String method, long params) {
        if (params == 0) {
            return 0;
        }
        final List<ClassDesc> types = MethodTypeDesc.ofDescriptor(method.substring(method.indexOf('('))).parameterList();
        long result = 0;
        for (int p = 0; p < types.size() && p < AVal.MAX_PARAMS; p++) {
            if ((params & (1L << p)) != 0 && namesChoice(program, types.get(p).descriptorString())) {
                result |= 1L << p;
            }
        }
        return result;
    }

    private static boolean namesChoice(Calls program, String descriptor) {
        if (descriptor.equals("I") || descriptor.equals("Ljava/lang/String;")) {
            return true;
        }
        if (!descriptor.startsWith("L")) {
            return false;
        }
        final ClassInfo info = program.classes().get(descriptor.substring(1, descriptor.length() - 1));
        return info != null && "java/lang/Enum".equals(info.superclass());
    }

    /** Tells what an argument is that a caller computes from what it's given itself. */
    interface Computed {
        /**
         * What an argument is for what the caller's callers give it.
         *
         * @param site the caller's call
         * @param arg the argument's index
         * @param down the calls from {@code site} down to the call asked about, {@code null} if not known
         * @return where it's chosen, or {@code null} if that can't be told
         */
        Selected at(Site site, int arg, Route down);
    }

    /**
     * Values passed through: the constants a caller passes, chosen at its site, its own
     * parameters followed further, and the callers of the method storing a field it passes.
     */
    private record Values(Computed computed) implements CallerWalk.Step {

        @Override
        public long at(CallerWalk walk, Site site, int index) {
            final Arg a = site.args()[index];
            final AVal.Passed v = a.value();
            Gap.Kind gap = v.isEmpty() && a.chosen().isEmpty() && a.gaps().isEmpty() ? Gap.Kind.UNKNOWN
                    : v.completeness() == AVal.Completeness.TOO_MANY ? Gap.Kind.TOO_MANY
                            : v.completeness() == AVal.Completeness.OPEN ? Gap.Kind.OPEN : null;
            if (gap == Gap.Kind.UNKNOWN && v.selectors() != 0 && computed != null && !walk.inHolder()) {
                // put together there from what its own callers pass
                final Selected s = computed.at(site, index, walk.current().from(site));
                if (s != null) {
                    walk.limited(s.limits());
                }
                if (s != null && !s.atCallers().isEmpty()) {
                    walk.hits.addAll(s.atCallers());
                    gap = s.all() ? null : gap;
                }
            }
            if (gap != null) {
                walk.gap(gap, site.callerMethod(), site, walk.current().from(site), v.causes());
            }
            final boolean open = v.completeness() != AVal.Completeness.EXACT;
            if (!v.consts().isEmpty()) {
                final Route route = walk.current().from(site);
                for (Object c : v.consts()) {
                    walk.hits.add(new Hit(c, site, route, null, open));
                }
            }
            for (Hit h : a.chosen()) {
                walk.hits.add(h.row() == null ? h : h.passedBy(site, walk.current().from(site)));
            }
            for (Gap g : a.gaps()) {
                // looked up by the caller: what isn't known there is its call's
                walk.gap(g.kind(), g.method(), g.at() == null ? site : g.at(),
                        g.at() == null ? walk.current().from(site) : null, g.causes());
            }
            // a field the caller passes on: from the callers of the method that stored it
            for (AVal.StoredParam sp : v.stored()) {
                if (CallerWalk.keepsAnyObject(sp)) {
                    walk.upHolder(sp, site);
                } else {
                    walk.upRead(sp, site);
                }
            }
            return v.params();
        }
    }

    /**
     * Constants selected by the parameters followed: chosen at a caller passing a constant or a
     * value computed at runtime for them, followed further where the argument depends on the
     * caller's own parameters, both for an argument that's both; at the call itself where they
     * come into a method nothing analyzed calls. What each caller chooses is evaluated once the walk is
     * done, as only then all the ways down from it are known.
     */
    private static final class Choices implements CallerWalk.Step {

        /** A caller's site choosing, and the method it calls. */
        private record Choice(Site site, CallerWalk.Reached of) {
        }

        private final Set<Object> consts;
        private final boolean open;
        private final Evaluation evaluation;
        private final Set<Choice> choices = new LinkedHashSet<>();
        /** The sites whose own callers choose, too. */
        private final Set<Site> chosenAbove = new HashSet<>();
        private boolean atCall;
        /** Whether something is chosen where it isn't evaluated. */
        private boolean elsewhere;

        Choices(Set<Object> consts, boolean open, Evaluation evaluation) {
            this.consts = consts;
            this.open = open;
            this.evaluation = evaluation;
        }

        @Override
        public long at(CallerWalk walk, Site site, int index) {
            final AVal.Passed v = site.args()[index].value();
            final long all = v.params() | v.selectors();
            // further up only through parameters naming the choice
            final long dependsOn = naming(walk.program(), site.callerMethod(), all);
            if (!v.consts().isEmpty() || v.completeness() != AVal.Completeness.EXACT || dependsOn != all
                    || dependsOn == 0 && v.stored().isEmpty()) {
                choices.add(new Choice(site, walk.current()));
                if (!v.causes().isEmpty()) {
                    // chosen there by what may be anything: the range, and why
                    walk.gap(Gap.Kind.OPEN, site.callerMethod(), site, walk.current().from(site), v.causes());
                }
            }
            if (dependsOn != 0) {
                chosenAbove.add(site);
            }
            // chosen where the field the caller passes was stored from a parameter
            for (AVal.StoredParam sp : v.stored()) {
                elsewhere = true;
                walk.upStored(sp, site);
            }
            return dependsOn;
        }

        @Override
        public void noCallers(CallerWalk walk, String method, Site via) {
            // chosen outside the analyzed code: where the constants are
            atCall = true;
            CallerWalk.Step.super.noCallers(walk, method, via);
        }

        /** What's chosen where, after the walk. */
        Selected selected(CallerWalk walk, Gaps gaps) {
            boolean all = !atCall && !elsewhere;
            for (Choice c : choices) {
                // what the caller passes, through the calls down to the call, evaluates to
                final Evaluation.Result e = evaluation == null ? null : evaluation.of(c.site(), c.of());
                final boolean orOther = e == null ? open : e.open();
                all &= e != null && !e.open() || chosenAbove.contains(c.site());
                final Route route = c.of().from(c.site());
                for (Object v : e == null ? consts : e.consts()) {
                    // once, whatever other way it comes down: the first is kept
                    if (walk.hits.stream()
                            .noneMatch(h -> h.site() == c.site() && h.open() == orOther && h.value().equals(v))) {
                        walk.hits.add(new Hit(v, c.site(), route, null, orOther));
                    }
                }
            }
            return new Selected(walk.hits, atCall, gaps.list(), all,
                    evaluation == null ? Set.of() : evaluation.limits());
        }
    }
}
