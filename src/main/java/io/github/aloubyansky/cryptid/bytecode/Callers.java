package io.github.aloubyansky.cryptid.bytecode;

import java.lang.constant.ClassDesc;
import java.lang.constant.ConstantDescs;
import java.lang.constant.MethodTypeDesc;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.Function;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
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
     * An argument as seen at a call site, in terms any analysis can use: without the caller's
     * objects.
     *
     * @param value its constants, the caller's parameters it may be passed through from, and the
     *        parameters of other methods kept in fields it may be, those of fields of objects of known
     *        sites left out when expanded into {@code chosen}
     * @param chosen constants of fields of objects of known sites, chosen at the calls on those
     *        objects in the caller's artifact, each with that call
     */
    public record Arg(AVal.Passed value, List<Hit> chosen) {

        /**
         * An argument without constants chosen elsewhere.
         *
         * @param value the argument
         */
        public Arg(AVal.Passed value) {
            this(value, List.of());
        }
    }

    /**
     * A call into an analyzed class. A site is equal to itself only.
     *
     * @param caller the calling method's interpretation
     * @param call the call, one of the caller's
     * @param artifact the caller's artifact, or {@code null} if not known
     * @param file the caller's source file, prefixed with its artifact path
     * @param args per parameter position: the argument, or {@code null} if not tracked
     */
    public record Site(Analyzer.MethodResult caller, CallSite call, ArtifactCoordinates artifact, String file, Arg[] args) {

        /**
         * The calling method.
         *
         * @return {@code owner.name+descriptor}
         */
        public String callerMethod() {
            return caller.method();
        }

        /**
         * The caller's source file.
         *
         * @return the file, without the artifact path
         */
        public String sourceFile() {
            return caller.sourceFile();
        }

        /**
         * The call's line.
         *
         * @return the line
         */
        public int line() {
            return call.line();
        }

        /**
         * The invoked method.
         *
         * @return its signature in sonar-java's format
         */
        public String signature() {
            return call.signature();
        }

        /**
         * The invoked method's name.
         *
         * @return the name
         */
        public String name() {
            return call.name();
        }

        /**
         * The call's element index in the caller's code.
         *
         * @return the index, or -1 if not known
         */
        public int index() {
            return call.index();
        }

        @Override
        public boolean equals(Object o) {
            return this == o;
        }

        @Override
        public int hashCode() {
            return System.identityHashCode(this);
        }
    }

    /**
     * The calls a value came down through as an argument, from the one in the method where it's
     * chosen to the one into the method of the call asked about. Of several ways down from one
     * place, the first in the order of the call sites.
     *
     * @param site the call
     * @param below the calls from the method it calls on, {@code null} if that's the method of the
     *        call asked about
     */
    public record Route(Site site, Route below) {
    }

    /**
     * A value resolved from a caller.
     *
     * @param value the constant
     * @param site the call site passing it
     * @param route the calls it came down through, {@code null} if not known, e.g. for a value kept in
     *        a field on the way
     * @param servedClass for a value of a callback only the JDK calls, e.g. a provider's {@code
     *     engineGenerateKey}, on objects the JCA creates from registrations: the class the value is
     *        chosen in, which a registration serving a reached use has to name for the value to be
     *        reported (roadmap: provider resolution); {@code null} otherwise
     * @param open whether the value the site passes may also be other than its constants, e.g. a
     *        runtime value on some path: the constants found there aren't all it may choose
     * @param row for a value of one of the objects a map holds, looked up by a key that isn't known,
     *        the lookup; {@code null} otherwise. The site is where the row is made, which doesn't
     *        choose it for the call: it's one of the lookup's alternatives
     */
    public record Hit(Object value, Site site, Route route, String servedClass, boolean open, Lookup row) {

        /** A value its site chooses. */
        public Hit(Object value, Site site, Route route, String servedClass, boolean open) {
            this(value, site, route, servedClass, open, null);
        }

        /** The value as a row of a lookup, unless it's one of another already. */
        Hit asRow(Lookup lookup) {
            return row != null ? this : new Hit(value, site, route, servedClass, open, lookup);
        }

        /** A row's value an argument passes, with the call passing it and that call's route. */
        Hit passedBy(Site by, Route down) {
            return row.by() != null ? this
                    : new Hit(value, site, down, servedClass, open, new Lookup(by));
        }
    }

    /**
     * A lookup in a map by a key that isn't known, whose value a call passes on.
     *
     * @param by the call passing it, {@code null} for the call asked about itself
     */
    public record Lookup(Site by) {

        /** A lookup in the method of the call asked about. */
        static final Lookup HERE = new Lookup(null);
    }

    /**
     * A call into an analyzed class, with the analysis of the caller's artifact, for questions
     * about its receiver's objects.
     *
     * @param analyzer the caller's artifact's analysis, or {@code null} if not kept
     * @param objects the calls on objects among that analysis's methods
     * @param caller the calling method
     * @param call the call
     * @param artifact the caller's artifact, or {@code null}
     * @param prefix the caller's artifact path followed by {@code /}, or empty
     */
    public record Call(Analyzer analyzer, ObjectCalls objects, Analyzer.MethodResult caller, CallSite call,
            ArtifactCoordinates artifact, String prefix) {

        /** The order calls are resolved in, as for sites. */
        static final Comparator<Call> ORDER = Comparator.comparing((Call c) -> c.prefix() + c.caller().sourceFile())
                .thenComparingInt(c -> c.call().line())
                .thenComparing(c -> c.caller().method())
                .thenComparing(c -> c.call().signature());
    }

    /**
     * Resolves a field read on the receiver of a method from its callers (see {@link
     * CallResolver#resolveOnReceiver}); if the objects calls call it on give no value, e.g. they
     * come from a lookup no caller resolves, from every call storing the field. A method nothing
     * calls gives nothing: a library's provision, resolved where a caller elsewhere uses it.
     *
     * @param program which calls may run a method
     * @param callsTo the calls reaching a method, by its declaring key, in {@link Call#ORDER}
     * @param params resolves parameters left over, through all callers of their methods
     * @param method the method reading the field
     * @param stored its stored parameter, tagged with the receiver
     * @return the constants found, each with the call site choosing it
     */
    static List<Hit> resolveOnReceiver(Calls program, Function<String, List<Call>> callsTo, CallResolver params,
            String method, AVal.StoredParam stored) {
        final List<Hit> hits = new ArrayList<>();
        final AVal.StoredParam ofThis = stored.outOf(method);
        if (onReceiver(program, callsTo, params, method, stored, ofThis, new HashSet<>(), hits) && hits.isEmpty()) {
            // calls whose objects give nothing, e.g. a provider a registry hands out, called through
            // its interface: every call storing the field, each value where it's chosen
            return everyStoring(program, params, method, ofThis);
        }
        return hits;
    }

    /**
     * Adds the values for the calls' objects; whether a call's objects gave nothing.
     *
     * @param ofThis the stored parameter read on the receiver of the method asked about, which is the
     *        same object all the way up: where a caller doesn't know it, it's still one of that class
     */
    private static boolean onReceiver(Calls program, Function<String, List<Call>> callsTo, CallResolver params,
            String method, AVal.StoredParam stored, AVal.StoredParam ofThis, Set<String> visited, List<Hit> hits) {
        // as far up the callers as receivers are passed on: each method once
        if (!visited.add(method + "#" + stored)) {
            return false;
        }
        // a callback only the JDK calls, e.g. a provider's engineGenerateKey, on objects it creates
        // from registrations: every caller of the storing method, until uses are resolved to the
        // registrations that serve them (roadmap: provider resolution)
        final List<Call> calls = reaching(program, callsTo, method);
        if (calls.isEmpty() && program.jdkMayCall(method)) {
            hits.addAll(everyStoring(program, params, method, ofThis));
            return false;
        }
        boolean unknown = false;
        for (Call c : calls) {
            if (c.analyzer() == null) {
                // the caller's objects aren't known: every caller of the storing method
                hits.addAll(params.resolveStored(ofThis));
                continue;
            }
            final int before = hits.size();
            final Set<AVal.StoredParam> inCaller = c.analyzer().onReceiver(stored, c.call(), c.caller().method());
            // the caller's own receiver, which its callers answer for: a method nothing calls passing
            // it on is a provision, not objects giving nothing; no answer is objects only opaque calls return
            boolean ownReceiverOnly = !inCaller.isEmpty();
            for (AVal.StoredParam sp : inCaller) {
                if (sp.anyObject()) {
                    // e.g. one a registry hands out: any of the class running the method, not of its siblings
                    ownReceiverOnly = false;
                    hits.addAll(params.resolveStored(ofThis));
                    continue;
                }
                final List<AVal.Ref> objects = new ArrayList<>(sp.objects());
                if (objects.remove(AVal.RECEIVER)) {
                    // the caller's own receiver: from its callers
                    unknown |= onReceiver(program, callsTo, params, c.caller().method(),
                            new AVal.StoredParam(sp.method(), sp.index(), List.of(AVal.RECEIVER)), ofThis, visited, hits);
                    if (objects.isEmpty()) {
                        continue;
                    }
                }
                ownReceiverOnly = false;
                c.objects().resolve(new AVal.StoredParam(sp.method(), sp.index(), List.copyOf(objects)), params,
                        new HashSet<>(), hits);
            }
            unknown |= !ownReceiverOnly && hits.size() == before;
        }
        return unknown;
    }

    /**
     * A field's values from every call storing it. For a method the JDK may call, e.g. a provider's
     * {@code engineGenerateKey}, each value is chosen in the class whose registration would make
     * the JCA create the object.
     */
    private static List<Hit> everyStoring(Calls program, CallResolver params, String method, AVal.StoredParam stored) {
        final List<Hit> found = params.resolveStored(stored);
        if (found.isEmpty() || !program.jdkMayCall(method)) {
            return found;
        }
        final List<Hit> served = new ArrayList<>(found.size());
        for (Hit h : found) {
            final String caller = h.site().callerMethod();
            served.add(new Hit(h.value(), h.site(), h.route(), caller.substring(0, caller.indexOf('.')).replace('/', '.'),
                    h.open(), h.row()));
        }
        return served;
    }

    /** The order call sites are resolved in, independent of the order they were found in. */
    static final Comparator<Site> SITE_ORDER = Comparator.comparing(Site::file)
            .thenComparingInt(Site::line)
            .thenComparing(Site::callerMethod)
            .thenComparing(Site::signature);

    /**
     * The site of a call, with its {@code String} and {@code int} arguments that carry constants
     * or parameter provenance.
     *
     * @param m the calling method
     * @param cs the call
     * @param artifact the caller's artifact, or {@code null} if not known
     * @param prefix the artifact path followed by {@code /}, or empty
     * @return the site, or {@code null} if no argument is of a type values are resolved for
     */
    static Site site(Analyzer.MethodResult m, CallSite cs, ArtifactCoordinates artifact, String prefix) {
        return site(m, cs, artifact, prefix, null);
    }

    /**
     * The site of a call, with its fields of objects of known sites expanded through the calls on
     * those objects among the caller's artifact's interpreted methods.
     *
     * @param objects the calls on objects in the caller's artifact, or {@code null} to leave fields
     *        of objects to resolve through all callers of the storing methods
     * @return the site, or {@code null} if no argument is of a type values are resolved for
     */
    static Site site(Analyzer.MethodResult m, CallSite cs, ArtifactCoordinates artifact, String prefix,
            ObjectCalls objects) {
        final List<ClassDesc> types = MethodTypeDesc.ofDescriptor(cs.descriptor).parameterList();
        Arg[] args = null;
        for (int p = 0; p < cs.args.length && p < types.size(); p++) {
            final AVal a = cs.args[p];
            if (!isResolvableType(types.get(p))) {
                continue;
            }
            if (args == null) {
                args = new Arg[cs.args.length];
            }
            // also an argument nothing is known about: the caller exists, passing a runtime value
            if (objects == null || a.stored().stream().allMatch(AVal.StoredParam::anyObject)) {
                args[p] = new Arg(a.passed());
                continue;
            }
            final List<Hit> chosen = new ArrayList<>();
            final Set<AVal.StoredParam> rest = new LinkedHashSet<>();
            final Set<AVal.StoredParam> visited = new HashSet<>();
            for (AVal.StoredParam sp : a.stored()) {
                objects.expand(sp.outOf(m.method()), visited, chosen, rest);
            }
            args[p] = new Arg(
                    new AVal.Passed(a.consts(), a.completeness(), a.params(), AVal.ordered(rest), a.selectors(), a.causes()),
                    List.copyOf(chosen));
        }
        return args == null ? null
                : new Site(m, cs, artifact, prefix + m.sourceFile(), args);
    }

    /**
     * Whether arguments of a type are indexed: {@code int}, and objects, e.g. a {@code String} or
     * a library's static field, the values specs turn into names and sizes.
     *
     * @param type the parameter type
     * @return {@code true} for {@code int} and class types
     */
    static boolean isResolvableType(ClassDesc type) {
        final String d = type.descriptorString();
        return d.charAt(0) == 'L' || d.equals("I");
    }

    /**
     * Returns the calls that may run a method: those to it and to the same method declared in its
     * class's supertypes.
     *
     * @param program which calls may run a method
     * @param callsTo the calls reaching a method, by its declaring key
     * @param method {@code owner.name+descriptor}
     * @return the calls, by the method they invoke as {@link Calls#named} orders them, each
     *         group in the order {@code callsTo} gives
     */
    static List<Call> reaching(Calls program, Function<String, List<Call>> callsTo, String method) {
        final List<Call> result = new ArrayList<>();
        for (String source : program.named(method)) {
            for (Call c : callsTo.apply(source)) {
                if (program.mayRun(c.call().receiverTypes(), method)) {
                    result.add(c);
                }
            }
        }
        return result;
    }

    /**
     * Resolves the values of a method's parameters from its callers, given the call sites
     * reaching each method.
     *
     * @param program which calls may run a method
     * @param sitesOf the call sites reaching a method, by its declaring key, in {@link #SITE_ORDER}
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
            long params, Flow.Gaps gaps) {
        return resolve(program, sitesOf, method, params, null, gaps, new LongAdder(), null);
    }

    /**
     * {@link #resolve(Calls, Function, String, long, Flow.Gaps)}, from calls that may be on objects of
     * a class, counting what routes leave out.
     *
     * @param on the class, see {@link Walk#mayBeOn}, or {@code null}
     * @param otherWays incremented for each other way down from a method already walked up from
     * @param computed tells what a caller computes from what it's given, or {@code null}
     */
    static List<Hit> resolve(Calls program, Function<String, List<Site>> sitesOf, String method,
            long params, String on, Flow.Gaps gaps, LongAdder otherWays, Computed computed) {
        final Walk walk = new Walk(program, sitesOf, new Values(computed), gaps, otherWays);
        walk.up(method, params, null, null, false, on, null);
        return walk.hits;
    }

    /**
     * Where constants selected by parameters of a method are chosen: up its callers as far as the
     * arguments passed for those parameters depend on the callers' own parameters.
     *
     * @param atCallers the constants, each at a caller's site choosing it: one passing a constant,
     *        or a value computed at runtime, for the parameters; the constants are the same at each
     * @param atCall whether they're also chosen outside the analyzed code, reported at the call
     *        itself: the parameters come into a method nothing analyzed calls
     * @param gaps where the choice is made by something nothing is known about, with why: a
     *        caller passing such a value, a method nothing analyzed calls
     * @param all whether every caller choosing gives constants, and nothing else: for a value of which
     *        none are known in its method, whether those found are all
     */
    public record Selected(List<Hit> atCallers, boolean atCall, List<Flow.Gap> gaps, boolean all) {

        /**
         * Chosen at the call only, with no gaps.
         *
         * @return the answer
         */
        static Selected atCallOnly() {
            return new Selected(List.of(), true, List.of(), false);
        }
    }

    /**
     * Resolves where constants selected by a method's parameters are chosen (see {@link Selected}).
     *
     * @param program which calls may run a method
     * @param sitesOf the call sites reaching a method, by its declaring key, in {@link #SITE_ORDER}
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
        final Flow.Gaps gaps = new Flow.Gaps();
        final Choices choices = new Choices(consts, open, evaluation);
        final Walk walk = new Walk(program, sitesOf, choices, gaps, new LongAdder());
        walk.up(method, naming, down);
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
    private record Values(Computed computed) implements Walk.Step {

        @Override
        public long at(Walk walk, Site site, int index) {
            final Arg a = site.args()[index];
            final AVal.Passed v = a.value();
            Flow.Kind gap = v.isEmpty() && a.chosen().isEmpty() ? Flow.Kind.UNKNOWN
                    : v.completeness() == AVal.Completeness.TOO_MANY ? Flow.Kind.TOO_MANY
                            : v.completeness() == AVal.Completeness.OPEN ? Flow.Kind.OPEN : null;
            if (gap == Flow.Kind.UNKNOWN && v.selectors() != 0 && computed != null && !walk.inHolder) {
                // put together there from what its own callers pass
                final Selected s = computed.at(site, index, walk.current.from(site));
                if (s != null && !s.atCallers().isEmpty()) {
                    walk.hits.addAll(s.atCallers());
                    gap = s.all() ? null : gap;
                }
            }
            if (gap != null) {
                walk.gap(gap, site.callerMethod(), site, walk.current.from(site), v.causes());
            }
            final boolean open = v.completeness() != AVal.Completeness.EXACT;
            if (!v.consts().isEmpty()) {
                final Route route = walk.current.from(site);
                for (Object c : v.consts()) {
                    walk.hits.add(new Hit(c, site, route, null, open));
                }
            }
            for (Hit h : a.chosen()) {
                walk.hits.add(h.row() == null ? h : h.passedBy(site, walk.current.from(site)));
            }
            // a field the caller passes on: from the callers of the method that stored it
            for (AVal.StoredParam sp : v.stored()) {
                if (Walk.keepsAnyObject(sp)) {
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
    private static final class Choices implements Walk.Step {

        /** A caller's site choosing, and the method it calls. */
        private record Choice(Site site, Walk.Reached of) {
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
        public long at(Walk walk, Site site, int index) {
            final AVal.Passed v = site.args()[index].value();
            final long all = v.params() | v.selectors();
            // further up only through parameters naming the choice
            final long dependsOn = naming(walk.program, site.callerMethod(), all);
            if (!v.consts().isEmpty() || v.completeness() != AVal.Completeness.EXACT || dependsOn != all
                    || dependsOn == 0 && v.stored().isEmpty()) {
                choices.add(new Choice(site, walk.current));
                if (!v.causes().isEmpty()) {
                    // chosen there by what may be anything: the range, and why
                    walk.gap(Flow.Kind.OPEN, site.callerMethod(), site, walk.current.from(site), v.causes());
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
        public void noCallers(Walk walk, String method, Site via) {
            // chosen outside the analyzed code: where the constants are
            atCall = true;
            Walk.Step.super.noCallers(walk, method, via);
        }

        /** What's chosen where, after the walk. */
        Selected selected(Walk walk, Flow.Gaps gaps) {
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
            return new Selected(walk.hits, atCall, gaps.list(), all);
        }
    }

    /**
     * A walk up the callers of a method, from the parameters followed: each call site reaching a
     * method, through supertypes too, and the arguments it passes for them, which a {@link Step}
     * reads, saying which of the caller's own parameters to follow further. Each method and set of
     * parameters is visited once. A method nothing analyzed calls is a gap, located at the site
     * passing the parameters into it.
     */
    static final class Walk {

        /** What a walk does at a caller's argument for a parameter followed. */
        interface Step {
            /**
             * Reads an argument.
             *
             * @param walk the walk, collecting hits and gaps, and walking further up
             * @param site the call site
             * @param index the index of its argument for a parameter followed
             * @return the caller's parameters to follow further, one bit per parameter index
             */
            long at(Walk walk, Site site, int index);

            /**
             * A method the walk reaches that nothing analyzed calls: a gap at the site passing the
             * parameters into it.
             *
             * @param walk the walk
             * @param method the method
             * @param via the site in it passing the parameters on, {@code null} for the call asked about
             */
            default void noCallers(Walk walk, String method, Site via) {
                walk.gap(Flow.Kind.UNKNOWN, method, via, walk.current.route(),
                        Set.of(AVal.Unknown.of(AVal.Cause.NO_CALLERS, method, method, -1)));
            }
        }

        private final Calls program;
        private final Function<String, List<Site>> sitesOf;
        private final Step step;
        private final Flow.Gaps gaps;
        private final LongAdder otherWays;
        private final Map<String, Reached> visited = new HashMap<>();
        /** The method and parameters whose callers are being read. */
        private Reached current;
        /** Whether what's followed is anything put into objects keeping any, see {@link #upHolder}. */
        private boolean inHolder;
        /** Whether a gap was left out there. */
        private boolean leftOut;

        /**
         * A method and parameters the walk reached.
         *
         * @param method the method
         * @param params the parameters followed
         * @param below the method it was first reached from, {@code null} for that of the call asked about
         * @param ways the ways the values come down from it, all once the walk is done; none for the
         *        method of the call asked about
         * @param routed whether the values come down as arguments all the way, the first way, so that
         *        the calls from the method are their route
         * @param route those calls; {@code null} if not {@code routed}, or for the method of the call
         *        asked about
         */
        record Reached(String method, long params, Reached below, List<Way> ways, boolean routed, Route route) {

            /** The route of a value chosen at a site calling the method, {@code null} if not known. */
            Route from(Site site) {
                return routed ? new Route(site, route) : null;
            }

            @Override
            public boolean equals(Object o) {
                return this == o;
            }

            @Override
            public int hashCode() {
                return System.identityHashCode(this);
            }
        }

        /**
         * A way values come down from a method.
         *
         * @param via the call passing them on, in the method, or, if they're {@code stored}, in the one
         *        reading the fields
         * @param to the method it calls
         * @param stored whether they're in fields stored from the method's parameters
         */
        record Way(Site via, Reached to, boolean stored) {
        }

        /** What the walk found, in the order found. */
        final List<Hit> hits = new ArrayList<>();

        /**
         * @param sitesOf the call sites reaching a method, by its declaring key, in {@link #SITE_ORDER}
         * @param gaps receives the gaps, or {@code null}
         * @param otherWays incremented for each other way down from a method already walked up from
         */
        Walk(Calls program, Function<String, List<Site>> sitesOf, Step step, Flow.Gaps gaps, LongAdder otherWays) {
            this.program = program;
            this.sitesOf = sitesOf;
            this.step = step;
            this.gaps = gaps;
            this.otherWays = otherWays;
        }

        /** Adds a gap, if collected. */
        void gap(Flow.Kind kind, String method, Site at, Route route, Set<AVal.Unknown> causes) {
            if (inHolder) {
                leftOut = true;
            } else if (gaps != null) {
                gaps.add(kind, method, at, route, causes);
            }
        }

        /** Whether a stored parameter is of a type any object is, as those of a pair or a list's node. */
        private static boolean keepsAnyObject(AVal.StoredParam p) {
            return MethodTypeDesc.ofDescriptor(p.method().substring(p.method().indexOf('('))).parameterType(p.index())
                    .equals(ConstantDescs.CD_Object);
        }

        /**
         * Walks up from the parameter of a method storing it in an object that keeps any, e.g. a
         * pair, where it isn't known which one the site reads: what's put into the others has
         * nothing to do with the call asked about, so only constants are taken from there, and
         * the rest is one gap at the site, not one at each place anything unknown is put into one.
         *
         * @param p the stored parameter
         * @param via the site passing on the value read
         */
        private void upHolder(AVal.StoredParam p, Site via) {
            if (inHolder) {
                upRead(p, via);
                return;
            }
            final Route route = current.from(via);
            final int before = hits.size();
            inHolder = true;
            leftOut = false;
            upRead(p, via);
            inHolder = false;
            if (leftOut) {
                gap(hits.size() > before ? Flow.Kind.OPEN : Flow.Kind.UNKNOWN, via.callerMethod(), via, route,
                        Set.of(AVal.Unknown.of(AVal.Cause.FIELD, p.method(), via.callerMethod(), via.line())));
            }
        }

        /**
         * Walks up from a method's parameters.
         *
         * @param method the method, {@code owner.name+descriptor}
         * @param params the parameters followed, one bit per parameter index
         * @param down the calls from {@code method} down to the call asked about, {@code null} for its
         *        own method
         */
        void up(String method, long params, Route down) {
            up(method, params, null, null, false, null, down);
        }

        /** Walks up from the parameter of a method storing a field read before the walk's calls, see {@link #up}. */
        private void upRead(AVal.StoredParam p, Site via) {
            up(p.method(), 1L << p.index(), via, null, false, p.readOn(), null);
        }

        /**
         * Walks up from the parameters of a method storing a field the site reads and passes on,
         * where the walk is.
         *
         * @param p the parameter stored, of e.g. a constructor
         * @param via the site passing the field's value on
         */
        void upStored(AVal.StoredParam p, Site via) {
            up(p.method(), 1L << p.index(), via, current, true, p.readOn(), null);
        }

        /** Whether a method is among those walked up from to another: a recursion, not another way. */
        private static boolean walkingUpFrom(String method, Reached from) {
            for (Reached f = from; f != null; f = f.below()) {
                if (f.method().equals(method)) {
                    return true;
                }
            }
            return false;
        }

        /** Whether a call's receiver is the caller's own, e.g. of {@code super(...)}, and nothing else. */
        private static boolean onItself(Site site) {
            final AVal r = site.call().receiver();
            return !site.call().isStatic() && r.mayBeThis() && !r.hasCreated() && r.params() == 0 && r.stored().isEmpty();
        }

        /** Whether a call may be on an object of a class, by the classes alone. */
        private boolean mayBeOn(Site site, String type) {
            if (site.call().isStatic()) {
                return true;
            }
            if (onItself(site)) {
                return program.mayBeBoth(type, ownerOf(site.callerMethod()));
            }
            final Set<String> types = site.call().receiverTypes();
            if (types == null) {
                return program.mayBeBoth(type, site.call().owner());
            }
            for (String t : types) {
                if (program.mayBeBoth(type, t)) {
                    return true;
                }
            }
            return false;
        }

        private static String ownerOf(String method) {
            return method.substring(0, method.indexOf('.'));
        }

        /**
         * @param via the site passing the values on, {@code null} for the call asked about
         * @param below the method {@code via} calls, {@code null} if what the values are evaluated for
         *        doesn't matter
         * @param stored whether {@code via} passes on fields stored from the method's parameters
         * @param on the class of the object the method is called on, {@code null} for any
         * @param down the calls from the method down to the call asked about, where the walk begins there
         */
        private void up(String method, long params, Site via, Reached below, boolean stored, String on, Route down) {
            // a method of an unrelated class stores into another object than its own, e.g. a builder
            // into what it builds: which one its calls are on says nothing of the object read
            final String type = on != null && program.mayBeBoth(on, ownerOf(method)) ? on : null;
            // as far up the callers as values are passed on: each method and parameter set once
            final String key = method + (inHolder ? "#any#" : "#") + params + (type == null ? "" : "#" + type);
            final Reached known = visited.get(key);
            if (known != null) {
                if (!walkingUpFrom(method, below)) {
                    otherWays.increment();
                }
                if (below != null) {
                    known.ways().add(new Way(via, below, stored));
                }
                return;
            }
            final boolean routed = via == null || !stored && below != null && below.routed();
            final Reached reached = new Reached(method, params, below, new ArrayList<>(1), routed,
                    via == null ? down : routed ? below.from(via) : null);
            if (below != null) {
                reached.ways().add(new Way(via, below, stored));
            }
            visited.put(key, reached);
            final List<Site> sites = new ArrayList<>();
            for (String source : program.named(method)) {
                for (Site s : sitesOf.apply(source)) {
                    // the method calling a supertype's declaration of itself, super.m(...), reaches
                    // that declaration, not the method
                    if ((source.equals(method) || !s.callerMethod().equals(method))
                            && program.mayRun(s.call().receiverTypes(), method)
                            && (type == null || mayBeOn(s, type))) {
                        sites.add(s);
                    }
                }
            }
            if (sites.isEmpty()) {
                // called from outside the analyzed code: chosen there
                current = reached;
                step.noCallers(this, method, via);
            }
            for (Site site : sites) {
                long callerParams = 0;
                for (int p = 0; p < site.args().length && p < AVal.MAX_PARAMS; p++) {
                    final Arg a = site.args()[p];
                    if (a != null && (params & (1L << p)) != 0) {
                        current = reached;
                        callerParams |= step.at(this, site, p);
                    }
                }
                if (callerParams != 0) {
                    // a constructor calling another, or a setter, on the same object
                    up(site.callerMethod(), callerParams, site, reached, false,
                            type != null && onItself(site) ? type : null, null);
                }
            }
        }
    }
}
