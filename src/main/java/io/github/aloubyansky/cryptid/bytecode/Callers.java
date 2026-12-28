package io.github.aloubyansky.cryptid.bytecode;

import java.lang.constant.ClassDesc;
import java.lang.constant.MethodTypeDesc;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.Function;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.program.ClassInfo;
import io.github.aloubyansky.cryptid.program.Hierarchy;
import io.github.aloubyansky.cryptid.program.Types;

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
     * @param hierarchy the class table, for the methods a call may dispatch to
     * @param callsTo the calls reaching a method, by its declaring key, in {@link Call#ORDER}
     * @param params resolves parameters left over, through all callers of their methods
     * @param method the method reading the field
     * @param stored its stored parameter, tagged with the receiver
     * @return the constants found, each with the call site choosing it
     */
    static List<Hit> resolveOnReceiver(Hierarchy hierarchy, Function<String, List<Call>> callsTo, CallResolver params,
            String method, AVal.StoredParam stored) {
        final List<Hit> hits = new ArrayList<>();
        if (onReceiver(hierarchy, callsTo, params, method, stored, new HashSet<>(), hits) && hits.isEmpty()) {
            // calls whose objects give nothing, e.g. a provider a registry hands out, called through
            // its interface: every call storing the field, each value where it's chosen
            return everyStoring(hierarchy, params, method, stored);
        }
        return hits;
    }

    /** Adds the values for the calls' objects; whether a call's objects gave nothing. */
    private static boolean onReceiver(Hierarchy hierarchy, Function<String, List<Call>> callsTo, CallResolver params,
            String method, AVal.StoredParam stored, Set<String> visited, List<Hit> hits) {
        // as far up the callers as receivers are passed on: each method once
        if (!visited.add(method + "#" + stored)) {
            return false;
        }
        // a callback only the JDK calls, e.g. a provider's engineGenerateKey, on objects it creates
        // from registrations: every caller of the storing method, until uses are resolved to the
        // registrations that serve them (roadmap: provider resolution)
        final List<Call> calls = reaching(hierarchy, callsTo, method);
        if (calls.isEmpty() && overridesJdk(hierarchy, method)) {
            hits.addAll(everyStoring(hierarchy, params, method, stored));
            return false;
        }
        boolean unknown = false;
        for (Call c : calls) {
            if (c.analyzer() == null) {
                // the caller's objects aren't known: every caller of the storing method
                hits.addAll(params.resolveStored(stored));
                continue;
            }
            final int before = hits.size();
            final Set<AVal.StoredParam> inCaller = c.analyzer().onReceiver(stored, c.call(), c.caller().method());
            // the caller's own receiver, which its callers answer for: a method nothing calls passing
            // it on is a provision, not objects giving nothing; no answer is objects only opaque calls return
            boolean ownReceiverOnly = !inCaller.isEmpty();
            for (AVal.StoredParam sp : inCaller) {
                final List<AVal.Ref> objects = new ArrayList<>(sp.objects());
                if (objects.remove(AVal.RECEIVER)) {
                    // the caller's own receiver: from its callers
                    unknown |= onReceiver(hierarchy, callsTo, params, c.caller().method(),
                            new AVal.StoredParam(sp.method(), sp.index(), List.of(AVal.RECEIVER)), visited, hits);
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
    private static List<Hit> everyStoring(Hierarchy hierarchy, CallResolver params, String method, AVal.StoredParam stored) {
        final List<Hit> found = params.resolveStored(stored);
        if (found.isEmpty() || !overridesJdk(hierarchy, method)) {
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

    /**
     * Whether a method overrides a method of the JDK, which the JDK may call on an object of its
     * class, e.g. an SPI's {@code engineGenerateKey}.
     *
     * @param hierarchy the class table
     * @param method {@code owner.name+descriptor}
     * @return {@code true} if a JDK supertype of its class declares or inherits it
     */
    static boolean overridesJdk(Hierarchy hierarchy, String method) {
        final int dot = method.indexOf('.');
        final String member = method.substring(dot + 1);
        final Deque<String> todo = new ArrayDeque<>(List.of(method.substring(0, dot)));
        final Set<String> seen = new HashSet<>();
        while (!todo.isEmpty()) {
            final String name = todo.pop();
            if (!seen.add(name)) {
                continue;
            }
            final ClassInfo info = hierarchy.get(name);
            if (info == null) {
                if (Types.jdkMembers(name).contains(member)) {
                    return true;
                }
                continue;
            }
            todo.add(info.superclass() == null ? "java/lang/Object" : info.superclass());
            todo.addAll(info.interfaces());
        }
        return false;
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
                objects.expand(sp, visited, chosen, rest);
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
     * @param hierarchy the class table
     * @param callsTo the calls reaching a method, by its declaring key
     * @param method {@code owner.name+descriptor}
     * @return the calls, by the method they invoke as {@link #dispatchSources} orders them, each
     *         group in the order {@code callsTo} gives
     */
    static List<Call> reaching(Hierarchy hierarchy, Function<String, List<Call>> callsTo, String method) {
        final List<String> sources = dispatchSources(hierarchy, method);
        if (sources.size() == 1) {
            return callsTo.apply(sources.get(0));
        }
        final List<Call> result = new ArrayList<>();
        for (String source : sources) {
            result.addAll(callsTo.apply(source));
        }
        return result;
    }

    /**
     * Returns the methods whose calls may dispatch to a method: itself, and the same method
     * declared in any of its class's supertypes.
     *
     * @param method {@code owner.name+descriptor}
     * @return method keys
     */
    static List<String> dispatchSources(Hierarchy hierarchy, String method) {
        final int dot = method.indexOf('.');
        final String owner = method.substring(0, dot);
        final String member = method.substring(dot + 1);
        final List<String> result = new ArrayList<>(List.of(method));
        if (member.startsWith("<init>") || member.startsWith("<clinit>")) {
            return result;
        }
        for (String t : hierarchy.supertypes(owner)) {
            final ClassInfo ci = hierarchy.get(t);
            if (ci != null && ci.methods().contains(member)) {
                result.add(t + "." + member);
            }
        }
        return result;
    }

    /**
     * Resolves the values of a method's parameters from its callers, given the call sites
     * reaching each method.
     *
     * @param hierarchy the class table, for the methods a call may dispatch to
     * @param sitesOf the call sites reaching a method, by its declaring key, in {@link #SITE_ORDER}
     * @param method the method, {@code owner.name+descriptor}
     * @param params the parameters to resolve, one bit per parameter index
     * @return the constants passed by callers, each with the call site passing it
     */
    static List<Hit> resolve(Hierarchy hierarchy, Function<String, List<Site>> sitesOf, String method,
            long params) {
        return resolve(hierarchy, sitesOf, method, params, null);
    }

    /**
     * Resolves the values of a method's parameters from its callers, collecting why the answer may
     * be incomplete: a caller passing an open or unknown value, or too many constants, and a method
     * the values are passed into that nothing analyzed calls, each located.
     *
     * @param gaps receives each gap; {@code null} not to collect them
     * @return the constants passed by callers, each with the call site passing it
     */
    static List<Hit> resolve(Hierarchy hierarchy, Function<String, List<Site>> sitesOf, String method,
            long params, Flow.Gaps gaps) {
        return resolve(hierarchy, sitesOf, method, params, gaps, new LongAdder());
    }

    /**
     * {@link #resolve(Hierarchy, Function, String, long, Flow.Gaps)}, counting what routes leave out.
     *
     * @param otherWays incremented for each other way down from a method already walked up from
     */
    static List<Hit> resolve(Hierarchy hierarchy, Function<String, List<Site>> sitesOf, String method,
            long params, Flow.Gaps gaps, LongAdder otherWays) {
        final Walk walk = new Walk(hierarchy, sitesOf, Walk.VALUES, gaps, otherWays);
        walk.up(method, params, null);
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
     */
    public record Selected(List<Hit> atCallers, boolean atCall, List<Flow.Gap> gaps) {

        /**
         * Chosen at the call only, with no gaps.
         *
         * @return the answer
         */
        static Selected atCallOnly() {
            return new Selected(List.of(), true, List.of());
        }
    }

    /**
     * A call on the way from a caller choosing a value down to the call asked about.
     *
     * @param via the call site
     * @param params the parameters of the method it calls that the value goes into
     * @param storedIn {@code null} if the value comes into the method of {@code via} as its
     *        parameters; otherwise read from fields there, stored from the parameters of this method,
     *        e.g. a constructor
     */
    public record Link(Site via, long params, String storedIn) {
    }

    /**
     * Constants a caller's choice gives the call asked about.
     *
     * @param consts the constants
     * @param open whether the value may also be other than them
     */
    public record Evaluated(Set<Object> consts, boolean open) {
    }

    /** Evaluates selected constants on what a caller passes, see {@link Analyzer#specializedCalls}. */
    public interface Evaluator {
        /**
         * Evaluates the value of the call asked about for what a caller passes.
         *
         * @param top the caller's call site
         * @param params the parameters of the method it calls that select the value
         * @param below the calls from that method down to the method of the call asked about, in
         *        order; empty if it calls that method
         * @return the constants, or {@code null} if not evaluated
         */
        Evaluated at(Site top, long params, List<Link> below);
    }

    /**
     * Resolves where constants selected by a method's parameters are chosen (see {@link Selected}).
     *
     * @param hierarchy the class table, for the methods a call may dispatch to
     * @param sitesOf the call sites reaching a method, by its declaring key, in {@link #SITE_ORDER}
     * @param method the method, {@code owner.name+descriptor}
     * @param selectors the parameters selecting the constants, one bit per parameter index
     * @param consts the constants
     * @param open whether the value may also be other than the constants
     * @return where they're chosen
     */
    static Selected select(Hierarchy hierarchy, Function<String, List<Site>> sitesOf, String method, long selectors,
            Set<Object> consts, boolean open) {
        return select(hierarchy, sitesOf, method, selectors, consts, open, null, new LongAdder());
    }

    /**
     * Resolves where constants selected by a method's parameters are chosen, as {@link
     * #select(Hierarchy, Function, String, long, Set, boolean)} does, each caller passing
     * constants given what they evaluate to.
     *
     * @param evaluator evaluates the constants on a caller's, or {@code null} for all at each
     * @param otherWays incremented for each other way down from a method already walked up from
     * @return where they're chosen
     */
    static Selected select(Hierarchy hierarchy, Function<String, List<Site>> sitesOf, String method, long selectors,
            Set<Object> consts, boolean open, Evaluator evaluator, LongAdder otherWays) {
        final long naming = naming(hierarchy, method, selectors);
        if (naming == 0) {
            // selected by objects' state, e.g. a message's: chosen where the mapping is
            return Selected.atCallOnly();
        }
        final boolean[] atCall = new boolean[1];
        final Flow.Gaps gaps = new Flow.Gaps();
        final Walk walk = new Walk(hierarchy, sitesOf, Walk.selecting(consts, open, atCall, evaluator), gaps, otherWays);
        walk.up(method, naming, null);
        return new Selected(walk.hits, atCall[0], gaps.list());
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
    static long naming(Hierarchy hierarchy, String method, long params) {
        if (params == 0) {
            return 0;
        }
        final List<ClassDesc> types = MethodTypeDesc.ofDescriptor(method.substring(method.indexOf('('))).parameterList();
        long result = 0;
        for (int p = 0; p < types.size() && p < AVal.MAX_PARAMS; p++) {
            if ((params & (1L << p)) != 0 && namesChoice(hierarchy, types.get(p).descriptorString())) {
                result |= 1L << p;
            }
        }
        return result;
    }

    private static boolean namesChoice(Hierarchy hierarchy, String descriptor) {
        if (descriptor.equals("I") || descriptor.equals("Ljava/lang/String;")) {
            return true;
        }
        if (!descriptor.startsWith("L")) {
            return false;
        }
        final ClassInfo info = hierarchy.get(descriptor.substring(1, descriptor.length() - 1));
        return info != null && "java/lang/Enum".equals(info.superclass());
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
             * @param arg its argument for a parameter followed
             * @return the caller's parameters to follow further, one bit per parameter index
             */
            long at(Walk walk, Site site, Arg arg);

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

        /**
         * Constants selected by the parameters followed: chosen at a caller passing a constant or a
         * value computed at runtime for them, followed further where the argument depends on the
         * caller's own parameters, both for an argument that's both; at the call itself where they
         * come into a method nothing analyzed calls.
         *
         * @param atCall set when they're chosen at the call itself
         */
        static Step selecting(Set<Object> consts, boolean open, boolean[] atCall, Evaluator evaluator) {
            return new Step() {
                @Override
                public long at(Walk walk, Site site, Arg a) {
                    final AVal.Passed v = a.value();
                    final long all = v.params() | v.selectors();
                    // further up only through parameters naming the choice
                    final long dependsOn = naming(walk.hierarchy, site.callerMethod(), all);
                    if (!v.consts().isEmpty() || v.completeness() != AVal.Completeness.EXACT || dependsOn != all
                            || dependsOn == 0 && v.stored().isEmpty()) {
                        chosenAt(walk, site);
                        if (!v.causes().isEmpty()) {
                            // chosen there by what may be anything: the range, and why
                            walk.gap(Flow.Kind.OPEN, site.callerMethod(), site, walk.current.from(site), v.causes());
                        }
                    }
                    // chosen where the field the caller passes was stored from a parameter
                    for (AVal.StoredParam sp : v.stored()) {
                        walk.upStored(sp.method(), 1L << sp.index(), site);
                    }
                    return dependsOn;
                }

                @Override
                public void noCallers(Walk walk, String method, Site via) {
                    // chosen outside the analyzed code: where the constants are
                    atCall[0] = true;
                    walk.gap(Flow.Kind.UNKNOWN, method, via, walk.current.route(),
                            Set.of(AVal.Unknown.of(AVal.Cause.NO_CALLERS, method, method, -1)));
                }

                private void chosenAt(Walk walk, Site site) {
                    // what the caller passes, through the calls down to the call, evaluates to
                    final Evaluated e = evaluator == null ? null : walk.evaluate(evaluator, site);
                    final boolean orOther = e == null ? open : e.open();
                    final Route route = walk.current.from(site);
                    for (Object c : e == null ? consts : e.consts()) {
                        // once, whatever other way it comes down: the first is kept
                        if (walk.hits.stream().noneMatch(h -> h.site() == site && h.open() == orOther && h.value().equals(c))) {
                            walk.hits.add(new Hit(c, site, route, null, orOther));
                        }
                    }
                }
            };
        }

        /**
         * Values passed through: the constants a caller passes, chosen at its site, its own
         * parameters followed further, and the callers of the method storing a field it passes.
         */
        static final Step VALUES = (walk, site, a) -> {
            final Flow.Kind gap = a.value().isEmpty() && a.chosen().isEmpty() ? Flow.Kind.UNKNOWN
                    : a.value().completeness() == AVal.Completeness.TOO_MANY ? Flow.Kind.TOO_MANY
                            : a.value().completeness() == AVal.Completeness.OPEN ? Flow.Kind.OPEN : null;
            if (gap != null) {
                walk.gap(gap, site.callerMethod(), site, walk.current.from(site), a.value().causes());
            }
            final boolean open = a.value().completeness() != AVal.Completeness.EXACT;
            if (!a.value().consts().isEmpty()) {
                final Route route = walk.current.from(site);
                for (Object c : a.value().consts()) {
                    walk.hits.add(new Hit(c, site, route, null, open));
                }
            }
            for (Hit h : a.chosen()) {
                walk.hits.add(h.row() == null ? h : h.passedBy(site, walk.current.from(site)));
            }
            // a field the caller passes on: from the callers of the method that stored it
            for (AVal.StoredParam sp : a.value().stored()) {
                walk.up(sp.method(), 1L << sp.index(), site);
            }
            return a.value().params();
        };

        private final Hierarchy hierarchy;
        private final Function<String, List<Site>> sitesOf;
        private final Step step;
        private final Flow.Gaps gaps;
        private final LongAdder otherWays;
        private final Set<String> visited = new HashSet<>();
        /** The method and parameters whose callers are being read, for {@link #evaluate} and routes. */
        private Frame current;

        /**
         * A method and parameters the walk reached.
         *
         * @param params the parameters followed
         * @param via the site passing them on, in the method or, for {@code stored}, in the method
         *        reading the fields; {@code null} for the call asked about
         * @param below the frame of the method {@code via} calls
         * @param passed whether the values come down to the call asked about as arguments, or
         *        through fields stored from a method's parameters
         * @param method the method
         * @param stored whether the values come from the method's parameters through fields read in
         *        the method of {@code via}
         * @param routed whether the values come down as arguments all the way, so that the calls
         *        from the method are their route
         * @param route those calls; {@code null} if not {@code routed}, or for the method of the call
         *        asked about
         */
        private record Frame(long params, Site via, Frame below, boolean passed, String method, boolean stored,
                boolean routed, Route route) {

            /** The route of a value chosen at a site calling the method, {@code null} if not known. */
            Route from(Site site) {
                return routed ? new Route(site, route) : null;
            }
        }

        /** What the walk found, in the order found. */
        final List<Hit> hits = new ArrayList<>();

        /**
         * @param sitesOf the call sites reaching a method, by its declaring key, in {@link #SITE_ORDER}
         * @param gaps receives the gaps, or {@code null}
         * @param otherWays incremented for each other way down from a method already walked up from
         */
        Walk(Hierarchy hierarchy, Function<String, List<Site>> sitesOf, Step step, Flow.Gaps gaps, LongAdder otherWays) {
            this.hierarchy = hierarchy;
            this.sitesOf = sitesOf;
            this.step = step;
            this.gaps = gaps;
            this.otherWays = otherWays;
        }

        /** Adds a gap, if collected. */
        void gap(Flow.Kind kind, String method, Site at, Route route, Set<AVal.Unknown> causes) {
            if (gaps != null) {
                gaps.add(kind, method, at, route, causes);
            }
        }

        /**
         * Walks up from a method's parameters.
         *
         * @param method the method, {@code owner.name+descriptor}
         * @param params the parameters followed, one bit per parameter index
         * @param via the site in {@code method} passing the values on, {@code null} for the call
         *        asked about
         */
        void up(String method, long params, Site via) {
            up(method, params, via, null, via == null, false);
        }

        /**
         * Walks up from the parameters of a method storing a field the site reads and passes on,
         * where the walk is.
         *
         * @param method the storing method, e.g. a constructor
         * @param params its parameters stored
         * @param via the site passing the field's value on
         */
        void upStored(String method, long params, Site via) {
            up(method, params, via, current, current != null && current.passed(), true);
        }

        /**
         * Evaluates the constants a caller's site gives the call asked about, through the calls
         * from the method it calls down to it, as the walk first reached them.
         */
        Evaluated evaluate(Evaluator evaluator, Site top) {
            if (current == null || !current.passed()) {
                return null;
            }
            final List<Link> below = new ArrayList<>();
            for (Frame f = current; f.via() != null; f = f.below()) {
                below.add(new Link(f.via(), f.below().params(), f.stored() ? f.method() : null));
            }
            return evaluator.at(top, current.params(), below);
        }

        /** Whether a method is among those walked up from to a frame: a recursion, not another way. */
        private static boolean walkingUpFrom(String method, Frame frame) {
            for (Frame f = frame; f != null; f = f.below()) {
                if (f.method().equals(method)) {
                    return true;
                }
            }
            return false;
        }

        private void up(String method, long params, Site via, Frame below, boolean passed, boolean stored) {
            // as far up the callers as values are passed on: each method and parameter set once
            if (!visited.add(method + "#" + params)) {
                if (!walkingUpFrom(method, below)) {
                    otherWays.increment();
                }
                return;
            }
            final boolean routed = via == null || !stored && below != null && below.routed();
            final Frame frame = new Frame(params, via, below, passed, method, stored, routed,
                    routed && via != null ? below.from(via) : null);
            final List<Site> sites = new ArrayList<>();
            for (String source : dispatchSources(hierarchy, method)) {
                for (Site s : sitesOf.apply(source)) {
                    // the method calling a supertype's declaration of itself, super.m(...), reaches
                    // that declaration, not the method
                    if (source.equals(method) || !s.callerMethod().equals(method)) {
                        sites.add(s);
                    }
                }
            }
            if (sites.isEmpty()) {
                // called from outside the analyzed code: chosen there
                current = frame;
                step.noCallers(this, method, via);
            }
            for (Site site : sites) {
                long callerParams = 0;
                for (int p = 0; p < site.args().length && p < AVal.MAX_PARAMS; p++) {
                    final Arg a = site.args()[p];
                    if (a != null && (params & (1L << p)) != 0) {
                        current = frame;
                        callerParams |= step.at(this, site, a);
                    }
                }
                if (callerParams != 0) {
                    up(site.callerMethod(), callerParams, site, frame, passed, false);
                }
            }
        }
    }
}
