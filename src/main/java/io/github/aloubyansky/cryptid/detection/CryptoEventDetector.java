package io.github.aloubyansky.cryptid.detection;

import com.ibm.engine.detection.ResolvedValue;
import com.ibm.engine.model.IAction;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.factory.IActionFactory;
import com.ibm.engine.model.factory.IValueFactory;
import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.CodeLocation;
import io.github.aloubyansky.cryptid.bytecode.Callers;
import io.github.aloubyansky.cryptid.bytecode.AVal;
import io.github.aloubyansky.cryptid.bytecode.Analyzer;
import io.github.aloubyansky.cryptid.bytecode.CallSite;
import io.github.aloubyansky.cryptid.bytecode.Flow;
import io.github.aloubyansky.cryptid.bytecode.MethodSource;
import io.github.aloubyansky.cryptid.bytecode.Types;
import io.github.aloubyansky.cryptid.detection.CryptoObjectGraph.CryptoApiCall;
import io.github.aloubyansky.cryptid.detection.CryptoObjectGraph.Alternative;
import io.github.aloubyansky.cryptid.detection.CryptoObjectGraph.Reached;
import io.github.aloubyansky.cryptid.spec.CryptoApiMatcher;
import io.github.aloubyansky.cryptid.spec.RegistryNames;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.ApiSpec;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.Arg;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.Context;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.Role;
import java.lang.constant.MethodTypeDesc;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.BiPredicate;

/**
 * Detects crypto events from the crypto API specs: each call to an API that reports on its own is
 * a finding, a tree of {@link CryptoEvent}s built from the method's {@link CryptoObjectGraph}: the
 * events on the created object the spec lists as next, and the events of the objects passed
 * through linking arguments, in the roles the specs give them.
 *
 * <p>Event trees are built the way the rule-based detection built sonar-cryptography's detection
 * stores: multi-valued arguments give one finding per value combination (up to {@link
 * #MAX_VARIANTS}), and arguments passed in from callers, which the {@link Flow} resolves, are
 * findings located at the caller. Unlike rule trees, a link accepts any object a specified
 * API creates, not only those a rule lists, and a link that may be one of several such objects is
 * a choice too, giving one finding per object.
 */
public final class CryptoEventDetector {

    /**
     * Most findings one match is split into, one per combination of the possible values of its
     * detectable arguments; beyond this, the values stay together in one finding.
     */
    public static final int MAX_VARIANTS = 16;

    private final CryptoApiMatcher matcher;
    private final Types types;
    private final ArtifactCoordinates artifact;
    private final String locationPrefix;
    private final Flow flow;
    private final RegistryNames registries;
    /** Whether the model reads a value added to an event, for choosing among the registered names of a service. */
    private final BiPredicate<CryptoEvent, IValue<Loc>> understood;

    /**
     * A choice in a finding: the constant of a detectable argument, or the object of a linking
     * argument, of a call site's parameter.
     */
    private record Point(CallSite call, int index, boolean object) {}

    private List<Finding> resolved = new ArrayList<>();
    private final List<JcaUse> uses = new ArrayList<>();
    /** Where values are chosen that may be other than the constants found. */
    /** The value factory of arguments naming an algorithm. */
    private static final String ALGORITHM = "AlgorithmFactory";
    private final Set<CodeLocation> openValues = new HashSet<>();
    /** Why values chosen at locations are unknown, rendered, see {@link #unresolved()}. */
    private final Map<CodeLocation, Set<String>> unresolved = new HashMap<>();
    private Map<Point, List<Object>> multiValued;
    private Map<Point, Object> chosen = Map.of();

    /**
     * Creates a detector for one JAR.
     *
     * @param matcher the spec matcher
     * @param types the class hierarchy
     * @param artifact the JAR's artifact, whose path is prepended to source file paths; {@code null}
     *     for none, and for locations without code locations, e.g. in tests
     * @param flow the values of arguments, e.g. {@code Flow.of(null)} for within methods only
     */
    public CryptoEventDetector(CryptoApiMatcher matcher, Types types, ArtifactCoordinates artifact, Flow flow) {
        this(matcher, types, artifact, flow, RegistryNames.NONE, (e, v) -> true);
    }

    /**
     * Creates a detector for one JAR, translating names with registries read from the analyzed code.
     *
     * @param matcher the spec matcher
     * @param types the class hierarchy
     * @param artifact the JAR's artifact, or {@code null}
     * @param flow the values of arguments
     * @param registries the names of the specs' registries, as the JAR sees the analyzed classes,
     *     and the names providers register for JCA services
     * @param understood whether the model reads a value added to an event: of the registered names
     *     of a service, the first it reads is taken
     */
    public CryptoEventDetector(CryptoApiMatcher matcher, Types types, ArtifactCoordinates artifact, Flow flow,
            RegistryNames registries, BiPredicate<CryptoEvent, IValue<Loc>> understood) {
        this.registries = registries;
        this.understood = understood;
        this.matcher = matcher;
        this.types = types;
        this.artifact = artifact;
        this.locationPrefix = artifact == null ? "" : ArtifactPaths.of(artifact) + "/";
        this.flow = flow;
    }

    /**
     * Whether a method calls a specified API: detection in a set of methods finds events only in
     * such methods. An event can be in a method without root APIs, e.g. {@code init} in a helper
     * the object is passed to, so these methods are kept too.
     *
     * @param method the method
     * @return {@code true} if the method may contain crypto events
     */
    public boolean mayDetect(Analyzer.MethodResult method) {
        for (CallSite cs : method.calls()) {
            if (mayDetect(cs)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Whether a call is to a specified API.
     *
     * @param cs the call, whose receiver and arguments needn't be known
     * @return {@code true} if a spec matches it
     */
    public boolean mayDetect(CallSite cs) {
        return !matcher.match(cs, types).isEmpty();
    }

    /**
     * Detects the findings of a method.
     *
     * @param method the method
     * @return the findings, by call site and then API, followed after each by the findings of
     *     values its callers pass
     */
    public List<Finding> detect(Analyzer.MethodResult method) {
        return detect(List.of(method));
    }

    /**
     * Detects the findings of methods, following crypto objects between them.
     *
     * @param methods the methods, e.g. a JAR's methods that may contain crypto events
     * @return the findings, by method, call site and then API, followed after each by the findings
     *     of values its callers pass
     */
    public List<Finding> detect(List<Analyzer.MethodResult> methods) {
        return detect(MethodSource.of(methods, types));
    }

    /**
     * Detects the findings of a source's methods, following crypto objects between them and into
     * the other methods the source has, e.g. callers in other JARs.
     *
     * @param methods the methods
     * @return the findings, as for {@link #detect(List)}; an occurrence in another artifact is
     *     located there
     */
    public List<Finding> detect(MethodSource methods) {
        final CryptoObjectGraph graph = CryptoObjectGraph.of(methods, matcher);
        final List<Finding> findings = new ArrayList<>();
        for (CryptoApiCall root : graph.roots()) {
            use(root.site());
            final List<CryptoEvent> events = variants(root, graph);
            for (CryptoEvent d : events) {
                findings.add(new Finding(Loc.of(root.site(), artifact), root.site(), d, events.size() > 1));
            }
            findings.addAll(resolved);
            resolved = new ArrayList<>();
        }
        return findings;
    }

    /**
     * The JCA uses among the calls detected, in detection order: each root call to an engine
     * class's {@code getInstance}, once.
     *
     * @return the uses found by the {@link #detect} calls so far
     */
    public List<JcaUse> uses() {
        return List.copyOf(uses);
    }

    /**
     * The locations where values are chosen that may be other than the constants found: the call
     * whose own value is open, e.g. a runtime value on some path, and each caller passing such a
     * value. The occurrences there are reported with their values open.
     *
     * @return the locations found by the {@link #detect} calls so far
     */
    public Set<CodeLocation> openValues() {
        return Set.copyOf(openValues);
    }

    /**
     * Why values chosen at locations may be something nothing is known about, see {@link
     * io.github.aloubyansky.cryptid.AssetOccurrence#unresolved()}.
     *
     * @return the causes by location, each list sorted
     */
    public Map<CodeLocation, List<String>> unresolved() {
        final Map<CodeLocation, List<String>> copy = new HashMap<>();
        unresolved.forEach((l, c) -> copy.put(l, List.copyOf(c)));
        return copy;
    }

    /**
     * Records the causes of an answer's gaps where they're reported, and returns where nothing is
     * known about an algorithm: at the call, if its value is nothing known and no constant is
     * chosen there, and at each caller passing such a value or method nothing calls, which take
     * {@link CryptoEvent#UNKNOWN_ALGORITHM} as their value. An algorithm's causes are recorded at
     * each gap; another argument's, e.g. a key's bytes, only where its constants are marked open.
     *
     * @return the caller sites with nothing known, as hits; the call itself is {@code atCall}
     */
    private List<Callers.Hit> unresolved(Flow.Values values, Loc loc, boolean algorithm, boolean[] atCall) {
        List<Callers.Hit> sites = List.of();
        for (Flow.Gap g : values.gaps()) {
            final CodeLocation where = g.at() == null ? loc.code() : CodeLocations.of(g.at());
            final boolean marked = algorithm || (g.at() == null ? !values.local().isEmpty() && g.kind() == Flow.Kind.OPEN
                    : g.kind() == Flow.Kind.CALLER_OPEN);
            if (where != null && marked && !g.causes().isEmpty()) {
                final Set<String> causes = unresolved.computeIfAbsent(where, k -> new TreeSet<>());
                for (AVal.Unknown u : g.causes()) {
                    causes.add(render(u));
                }
            }
            if (!algorithm || !g.unresolved()) {
                continue;
            }
            if (g.at() == null) {
                atCall[0] |= values.local().isEmpty();
            } else {
                if (sites.isEmpty()) {
                    sites = new ArrayList<>();
                }
                sites.add(new Callers.Hit(CryptoEvent.UNKNOWN_ALGORITHM, g.at(), null, false));
            }
        }
        return sites;
    }

    /** A cause as the CBOM says it: {@code <kind> <detail> <method>:<line>}, the place left out where there's none. */
    private static String render(AVal.Unknown u) {
        final StringBuilder sb = new StringBuilder(u.kind().label()).append(' ').append(u.detail());
        if (u.method() != null && !u.method().equals(u.detail())) {
            sb.append(' ').append(u.method());
            if (u.line() > 0) {
                sb.append(':').append(u.line());
            }
        }
        return sb.toString();
    }

    /** Records a call to a JCA engine class's getInstance, with the names and providers it may take. */
    private void use(CallSite cs) {
        final String type = JcaUse.ENGINES.get(cs.owner());
        final CodeLocation at = artifact == null ? null : Loc.of(cs, artifact).code();
        if (type == null || at == null || !cs.name().equals("getInstance") || !cs.isStatic() || cs.args().length == 0
                || uses.stream().anyMatch(u -> u.at().equals(at))) {
            return;
        }
        final List<String> params = MethodTypeDesc.ofDescriptor(cs.descriptor()).parameterList().stream()
                .map(d -> d.descriptorString()).toList();
        if (!params.get(0).equals("Ljava/lang/String;")) {
            return;
        }
        final Set<String> names = new TreeSet<>(strings(flow.values(cs, 0)));
        final Set<String> providers = new TreeSet<>();
        if (params.size() > 1) {
            final Set<String> given = params.get(1).equals("Ljava/lang/String;") ? strings(flow.values(cs, 1)) : Set.of();
            providers.addAll(given);
            if (given.isEmpty() || !params.get(1).equals("Ljava/lang/String;")) {
                providers.add("?");
            }
        }
        uses.add(new JcaUse(type, Collections.unmodifiableSet(names), Collections.unmodifiableSet(providers), at));
    }

    /** The string constants of an argument, chosen in its method and by callers. */
    private static Set<String> strings(Flow.Values v) {
        final Set<String> result = new TreeSet<>();
        v.local().forEach(c -> {
            final String s = AVal.text(c);
            if (s != null) {
                result.add(s);
            }
        });
        v.fromCallers().forEach(h -> {
            final String s = AVal.text(h.value());
            if (s != null) {
                result.add(s);
            }
        });
        return result;
    }

    private List<CryptoEvent> variants(CryptoApiCall root, CryptoObjectGraph graph) {
        final String file = file(root.site());
        final List<Reached> start = List.of(new Reached(root, CallChain.ROOT));
        multiValued = new LinkedHashMap<>();
        final CryptoEvent merged = CryptoEvent.of(root.spec(), root.spec().context(), file);
        process(merged, start, graph, Set.of());
        Map<Point, List<Object>> points = multiValued;
        multiValued = null;
        long count = variants(points);
        if (count > MAX_VARIANTS && points.keySet().stream().anyMatch(p -> p.index() == ALTERNATIVES)) {
            // values first: alternative calls split a finding only where there's room
            points = new LinkedHashMap<>(points);
            points.keySet().removeIf(p -> p.index() == ALTERNATIVES);
            count = variants(points);
        }
        if (points.isEmpty() || count > MAX_VARIANTS) {
            return List.of(merged);
        }
        List<Map<Point, Object>> combinations = List.of(Map.of());
        for (Map.Entry<Point, List<Object>> e : points.entrySet()) {
            final List<Map<Point, Object>> next = new ArrayList<>();
            for (Map<Point, Object> c : combinations) {
                for (Object v : e.getValue()) {
                    final Map<Point, Object> m = new LinkedHashMap<>(c);
                    m.put(e.getKey(), v);
                    next.add(m);
                }
            }
            combinations = next;
        }
        final List<Finding> fromCallers = resolved;
        resolved = new ArrayList<>();
        final List<CryptoEvent> events = new ArrayList<>();
        for (Map<Point, Object> c : combinations) {
            chosen = c;
            final CryptoEvent d = CryptoEvent.of(root.spec(), root.spec().context(), file);
            process(d, start, graph, Set.of());
            events.add(d);
        }
        chosen = Map.of();
        resolved = fromCallers;
        return events;
    }

    /** The number of findings choices give, one per combination. */
    private static long variants(Map<Point, List<Object>> points) {
        long count = 1;
        for (List<Object> values : points.values()) {
            count *= values.size();
        }
        return count;
    }

    private Collection<Object> values(CallSite cs, int index, Set<Object> local) {
        final Point point = new Point(cs, index, false);
        final Object v = chosen.get(point);
        if (v != null) {
            return List.of(v);
        }
        if (multiValued != null && local.size() > 1) {
            multiValued.putIfAbsent(point, List.copyOf(local));
        }
        return local;
    }

    @SuppressWarnings("unchecked")
    /**
     * Fills an event from its calls, and attaches the events of the objects they link.
     *
     * @param ancestors the ids of the call sites of the events above this one: a linked call
     *     among them is a cycle between objects and isn't attached again, which is what bounds
     *     the tree
     */
    private void process(CryptoEvent store, List<Reached> calls, CryptoObjectGraph graph, Set<CallSite> ancestors) {
        final Set<CallSite> chain = new HashSet<>(ancestors);
        for (Reached r : calls) {
            chain.add(r.call().site());
        }
        final ApiSpec spec = store.spec();
        final Context context = store.context();
        final String file = store.file();
        for (Reached reached : calls) {
            final CallSite cs = reached.call().site();
            final CallChain path = reached.path();
            final Loc loc = Loc.of(cs, artifact(reached.call(), graph));
            store.at(loc);
            if (spec.action() != null) {
                final Object factory = ValueFactories.create(spec.action());
                if (factory == null) {
                    store.action((IAction<Loc>) ValueFactories.lambdaAction(spec.action(), loc));
                } else {
                    ((IActionFactory<Loc>) factory).apply(loc).ifPresent(store::action);
                }
            }
            for (Arg arg : spec.args()) {
                final int k = arg.index();
                if (k >= cs.args().length) {
                    continue;
                }
                if (arg.value() != null) {
                    final Flow.Values values = flow.values(cs, k);
                    if (!values.local().isEmpty() && values.has(Flow.Kind.OPEN)) {
                        // the constants chosen here may be others too, e.g. a runtime value on some path
                        openValues.add(loc.code());
                    }
                    // an algorithm nothing is known about: an unknown one of the API's kind, where it's chosen
                    final boolean[] unknownHere = new boolean[1];
                    final List<Callers.Hit> unknownAtCallers = unresolved(values, loc, ALGORITHM.equals(arg.value().factory()), unknownHere);
                    final IValueFactory<Loc> factory = (IValueFactory<Loc>) ValueFactories.create(arg.value());
                    Collection<Object> constants = values(cs, k, values.local());
                    if (constants.isEmpty() && unknownHere[0]) {
                        constants = List.of(CryptoEvent.UNKNOWN_ALGORITHM);
                    }
                    for (Object constant : constants) {
                        final Object c = constant == CryptoEvent.UNKNOWN_ALGORITHM ? constant
                                : registered(spec, context, arg, factory, matcher.name(arg.value(), constant, registries), loc);
                        if (c == null) {
                            continue;
                        }
                        factory.apply(new ResolvedValue<>(c, loc)).ifPresent(v -> {
                            if (arg.movedUnder() != null) {
                                final CryptoEvent sub = CryptoEvent.of(spec, context, file);
                                sub.addValue(arg.movedUnder(), v);
                                store.attach(arg.movedUnder(), sub);
                            } else {
                                store.addValue(k, v);
                            }
                        });
                    }
                    fromCallers(spec, context, arg, factory, cs, values.fromCallers(), graph, chain);
                    fromCallers(spec, context, arg, factory, cs, unknownAtCallers, graph, chain);
                }
                if (arg.link()) {
                    follow(store, k, linked(cs, k, cs.args()[k], path, graph), arg.roles(), context, graph, chain);
                }
            }
            if (!spec.next().isEmpty() && cs.created() >= 0) {
                follow(store, -1, next(spec, cs, path, graph), spec.nextRoles(), context, graph, chain);
            }
        }
    }

    /**
     * The calls on the object a call creates that its spec lists as next, on a path: in the
     * spec's order, then call order, as translation attaches them in this order, e.g. a
     * signature's verify action before the parameters set on it.
     */
    private static List<Reached> next(ApiSpec spec, CallSite cs, CallChain path, CryptoObjectGraph graph) {
        return graph.createdBy(cs, path).stream()
                .filter(r -> spec.next().contains(r.call().spec().api()))
                .sorted(Comparator.comparingInt(r -> spec.next().indexOf(r.call().spec().api())))
                .toList();
    }

    /**
     * The calls of the objects a linking argument may be. When it may be one of several objects
     * with calls to specified APIs, e.g. a parameter spec chosen in a {@code switch}, each is a
     * choice, as each constant of a multi-valued argument is: one finding per object, instead of
     * one finding holding them all, where translation would keep one of them.
     */
    private List<Reached> linked(CallSite cs, int index, AVal value, CallChain path, CryptoObjectGraph graph) {
        final List<Alternative> alternatives = graph.alternatives(cs, value);
        if (!alternatives.isEmpty()) {
            return chosen(cs, index, value, path, graph, alternatives);
        }
        if (value.createdSites().size() < 2) {
            return graph.related(cs, value, path);
        }
        final Point point = new Point(cs, index, true);
        final Object origin = chosen.get(point);
        if (origin != null) {
            return graph.related(cs, Set.of((Integer) origin), value.params(), path);
        }
        if (multiValued != null) {
            final List<Object> objects = new ArrayList<>();
            for (int o : value.createdSites()) {
                if (!graph.related(cs, Set.of(o), 0, path).isEmpty()) {
                    objects.add(o);
                }
            }
            if (objects.size() > 1) {
                multiValued.putIfAbsent(point, objects);
            }
        }
        return graph.related(cs, value, path);
    }

    /**
     * The calls of the object a linking argument is, where it's a call's result that may be one of
     * several objects inside the method returning it, e.g. a getter's own key or a setter's: one
     * finding per object with calls to specified APIs, as for an argument that may be several
     * objects; the one, where only one has; none, where no choice is made.
     */
    private List<Reached> chosen(CallSite cs, int index, AVal value, CallChain path, CryptoObjectGraph graph,
            List<Alternative> alternatives) {
        final Point point = new Point(cs, index, true);
        final Object chosenAlternative = chosen.get(point);
        if (chosenAlternative != null) {
            return graph.related(cs, value, path, alternatives.get((Integer) chosenAlternative));
        }
        final List<Object> options = new ArrayList<>();
        List<Reached> only = List.of();
        for (int i = 0; i < alternatives.size(); i++) {
            final List<Reached> calls = graph.related(cs, value, path, alternatives.get(i));
            if (!calls.isEmpty()) {
                options.add(i);
                only = calls;
            }
        }
        if (options.size() == 1) {
            return only;
        }
        if (multiValued != null && options.size() > 1) {
            multiValued.putIfAbsent(point, options);
        }
        return graph.related(cs, value, path);
    }

    /**
     * Attaches the related calls to the parent, one child event per API, holding all its
     * calls, as rule trees held all calls of a rule.
     */
    private void follow(CryptoEvent parent, int index, List<Reached> related, List<Role> roles, Context parentContext,
            CryptoObjectGraph graph, Set<CallSite> ancestors) {
        related = related.stream().filter(r -> !ancestors.contains(r.call().site())).toList();
        if (related.isEmpty()) {
            return;
        }
        // one child event per API and source file, holding all its calls there, as rule trees
        // held all calls of a rule; calls in other files are events of their own file
        final Map<ApiSpec, Map<String, List<Reached>>> byApi = new LinkedHashMap<>();
        for (Reached r : related) {
            byApi.computeIfAbsent(r.call().spec(), k -> new LinkedHashMap<>())
                    .computeIfAbsent(file(r.call(), graph), k -> new ArrayList<>()).add(r);
        }
        byApi.forEach((spec, byFile) -> byFile.forEach((file, calls) -> {
            final CryptoEvent child = CryptoEvent.of(spec, role(roles, parentContext, spec), file);
            parent.attach(index, child);
            process(child, alternative(calls), graph, ancestors);
        }));
    }

    /**
     * The calls of one API on an object that run, or one of them where they're alternatives: calls
     * in one method none of which may run after another, e.g. {@code setParameter} with a
     * different spec in each branch of an {@code if} chain. Each alternative is a choice, as a
     * value of a multi-valued argument is: one finding per alternative, instead of one finding
     * holding them all, where translation would keep one.
     */
    private List<Reached> alternative(List<Reached> calls) {
        // calls on one object, in one method: the calls creating several objects are a choice of objects already
        if (calls.size() < 2 || calls.stream().map(r -> r.call().site().method()).distinct().count() > 1
                || calls.stream().anyMatch(r -> r.call().site().name().equals("<init>"))
                || calls.stream().map(r -> r.call().site().receiver().createdSites()).distinct().count() > 1
                || calls.stream().map(r -> r.call().site().receiver().params()).distinct().count() > 1) {
            return calls;
        }
        for (int i = 0; i < calls.size(); i++) {
            for (int j = i + 1; j < calls.size(); j++) {
                if (calls.get(i).call().site().ordered(calls.get(j).call().site())) {
                    return calls;
                }
            }
        }
        final Point point = new Point(calls.get(0).call().site(), ALTERNATIVES, true);
        final Object chosenCall = chosen.get(point);
        if (chosenCall != null) {
            return List.of(calls.get((Integer) chosenCall));
        }
        if (multiValued != null) {
            final List<Object> options = new ArrayList<>();
            for (int i = 0; i < calls.size(); i++) {
                options.add(i);
            }
            multiValued.putIfAbsent(point, options);
        }
        return calls;
    }

    /** The {@link Point} index of a choice among alternative calls. */
    private static final int ALTERNATIVES = -2;

    /** The source file of a call, prefixed with the artifact path. */
    private String file(CallSite cs) {
        return locationPrefix + cs.sourceFile();
    }

    /** The source file of a call, prefixed with the path of the artifact it's in. */
    private String file(CryptoApiCall call, CryptoObjectGraph graph) {
        final ArtifactCoordinates in = graph.artifact(call);
        return in == null ? file(call.site()) : ArtifactPaths.of(in) + "/" + call.site().sourceFile();
    }

    /** The artifact a call is in: the JAR's, unless the graph reached it in another. */
    private ArtifactCoordinates artifact(CryptoApiCall call, CryptoObjectGraph graph) {
        final ArtifactCoordinates in = graph.artifact(call);
        return in == null ? artifact : in;
    }

    /**
     * The context a linked object plays its role in.
     *
     * @param roles the roles of the link: the linking argument's or the next calls'
     * @param parent the context of the event linking it
     * @param linked the spec of the API that created the linked object
     * @return the first role that applies under the parent's context and to the linked API, else
     *     the linked API's own context
     */
    static Context role(List<Role> roles, Context parent, ApiSpec linked) {
        for (Role r : roles) {
            if ((r.when() == null || r.when().equals(parent)) && (r.api() == null || r.api().equals(linked.api()))) {
                return r.context();
            }
        }
        return linked.context();
    }

    /**
     * Whether the caller's call is a finding of its own: a call to a root API, e.g. a library
     * constructor delegating to another one passes on the value its caller gave it. The caller's
     * finding reports the value, with the events on the object, so resolving it here would report
     * it again with less.
     */
    private boolean reportedAtCaller(Callers.Site site) {
        final String signature = site.signature();
        final String owner = signature.substring(0, signature.indexOf('#')).replace('.', '/');
        final String descriptor = signature.substring(signature.indexOf('('));
        final CallSite call = new CallSite(-1, site.callerMethod(), site.file(), owner, site.name(), descriptor, false,
                site.line(), MethodTypeDesc.ofDescriptor(descriptor).parameterCount());
        return matcher.match(call, types).stream().anyMatch(ApiSpec::root);
    }

    /**
     * For a value whose spec reads names of a JCA service ({@code registered}), the first of the
     * name and the other names its service is registered under that the model reads, e.g. {@code
     * SHA256WITHRSASSA-PSS} for Bouncy Castle's {@code SHA256withRSAandMGF1}; the name itself if
     * the model reads none, or no provider registers it.
     */
    private Object registered(ApiSpec spec, Context context, Arg arg, IValueFactory<Loc> factory, Object name, Loc loc) {
        final String type = arg.value() == null ? null : arg.value().registered();
        if (type == null || !(name instanceof String s)) {
            return name;
        }
        final List<String> others = registries.registered(type, s);
        if (others.isEmpty()) {
            return name;
        }
        final CryptoEvent probe = CryptoEvent.of(spec, context, loc.file());
        final List<String> candidates = new ArrayList<>(List.of(s));
        candidates.addAll(others);
        for (String candidate : candidates) {
            final Optional<IValue<Loc>> v = factory.apply(new ResolvedValue<>(candidate, loc));
            if (v.isPresent() && understood.test(probe, v.get())) {
                return candidate;
            }
        }
        return name;
    }

    @SuppressWarnings("unchecked")
    private void fromCallers(ApiSpec spec, Context context, Arg arg, IValueFactory<Loc> factory, CallSite cs,
            List<Callers.Hit> hits, CryptoObjectGraph graph, Set<CallSite> chain) {
        final int index = arg.movedUnder() != null ? arg.movedUnder() : arg.index();
        for (Callers.Hit hit : hits) {
            final Callers.Site site = hit.site();
            if (reportedAtCaller(site)) {
                continue;
            }
            final Loc at = new Loc(site.file(), site.line(), site.signature(), site.name(), CodeLocations.of(site));
            if (hit.open()) {
                openValues.add(at.code());
            }
            final Object c = hit.value() == CryptoEvent.UNKNOWN_ALGORITHM ? hit.value()
                    : registered(spec, context, arg, factory, matcher.name(arg.value(), hit.value(), registries), at);
            if (c == null) {
                continue;
            }
            factory.apply(new ResolvedValue<>(c, at)).ifPresent(v -> {
                final CryptoEvent d = CryptoEvent.of(spec, context, site.file());
                d.addValue(index, v);
                // the object as the caller passing the value receives it, e.g. the cipher a
                // helper creates with the caller's name, initialized there with the caller's key
                if (!spec.next().isEmpty() && cs.created() >= 0) {
                    graph.call(cs, site.callerMethod(), site.line(), Objects.equals(site.artifact(), artifact) ? null : site.artifact()).ifPresent(caller -> follow(d, -1,
                            next(spec, cs, CallChain.ROOT.enter(caller), graph), spec.nextRoles(), context, graph, chain));
                }
                resolved.add(new Finding(at, cs, d, true, hit.servedClass()));
            });
        }
    }
}
