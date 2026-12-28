package io.github.aloubyansky.cryptid.detection;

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
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.BiPredicate;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.CodeLocation;
import io.github.aloubyansky.cryptid.OccurrenceMarks;
import io.github.aloubyansky.cryptid.bytecode.AVal;
import io.github.aloubyansky.cryptid.bytecode.Analyzer;
import io.github.aloubyansky.cryptid.bytecode.CallSite;
import io.github.aloubyansky.cryptid.bytecode.Callers;
import io.github.aloubyansky.cryptid.bytecode.Flow;
import io.github.aloubyansky.cryptid.bytecode.MethodSource;
import io.github.aloubyansky.cryptid.detection.CryptoCallIndex.Alternative;
import io.github.aloubyansky.cryptid.detection.CryptoCallIndex.CryptoApiCall;
import io.github.aloubyansky.cryptid.detection.CryptoCallIndex.Reached;
import io.github.aloubyansky.cryptid.detection.FindingGraphBuilder.ArgumentValues;
import io.github.aloubyansky.cryptid.detection.FindingGraphBuilder.CallerValue;
import io.github.aloubyansky.cryptid.jca.JcaUse;
import io.github.aloubyansky.cryptid.program.CalledMethod;
import io.github.aloubyansky.cryptid.program.Types;
import io.github.aloubyansky.cryptid.spec.CryptoApiMatcher;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.ApiSpec;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.Arg;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.Context;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.Role;
import io.github.aloubyansky.cryptid.spec.RegistryNames;

/**
 * Detects crypto events from the crypto API specs: each call to an API that reports on its own is
 * a finding, a tree of {@link Detection}s built from the method's {@link CryptoCallIndex}: the
 * events on the created object the spec lists as next, and the events of the objects passed
 * through linking arguments, in the roles the specs give them.
 *
 * <p>
 * Event trees are built the way the rule-based detection built sonar-cryptography's detection
 * stores: multi-valued arguments give one finding per value combination (up to {@link
 * #MAX_VARIANTS}), and arguments passed in from callers, which the {@link Flow} resolves, are
 * findings located at the caller. Unlike rule trees, a link accepts any object a specified
 * API creates, not only those a rule lists, and a link that may be one of several such objects is
 * a choice too, giving one finding per object.
 */
public final class CryptoDetector {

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
    private final BiPredicate<Detection, CryptoEvent.Value> understood;

    /**
     * A choice in a finding: the constant of a detectable argument, or the object of a linking
     * argument, of a call site's parameter.
     */
    private record Point(CallSite call, int index, boolean object) {
    }

    private List<Finding> resolved = new ArrayList<>();
    private final List<JcaUse> uses = new ArrayList<>();
    /** The value factory of arguments naming an algorithm. */
    private static final String ALGORITHM = "AlgorithmFactory";
    private Map<Point, List<Object>> multiValued;
    private Map<Point, Object> chosen = Map.of();

    /**
     * Creates a detector for one JAR.
     *
     * @param matcher the spec matcher
     * @param types the class hierarchy
     * @param artifact the JAR's artifact, whose path is prepended to source file paths; {@code null}
     *        for none, and for locations without code locations, e.g. in tests
     * @param flow the values of arguments, e.g. {@code Flow.of(null)} for within methods only
     */
    public CryptoDetector(CryptoApiMatcher matcher, Types types, ArtifactCoordinates artifact, Flow flow) {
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
     *        and the names providers register for JCA services
     * @param understood whether the model reads a value added to an event: of the registered names
     *        of a service, the first it reads is taken
     */
    public CryptoDetector(CryptoApiMatcher matcher, Types types, ArtifactCoordinates artifact, Flow flow,
            RegistryNames registries, BiPredicate<Detection, CryptoEvent.Value> understood) {
        this.registries = registries;
        this.understood = understood;
        this.matcher = matcher;
        this.types = types;
        this.artifact = artifact;
        this.locationPrefix = artifact == null ? "" : artifact.path() + "/";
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
     * @param cs the call
     * @return {@code true} if a spec matches it
     */
    public boolean mayDetect(CalledMethod cs) {
        return !matcher.match(cs, types).isEmpty();
    }

    /**
     * Detects the findings of a method.
     *
     * @param method the method
     * @return the findings, by call site and then API, followed after each by the findings of
     *         values its callers pass
     */
    public List<Finding> detect(Analyzer.MethodResult method) {
        return detect(List.of(method));
    }

    /**
     * Detects the findings of methods, following crypto objects between them.
     *
     * @param methods the methods, e.g. a JAR's methods that may contain crypto events
     * @return the findings, by method, call site and then API, followed after each by the findings
     *         of values its callers pass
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
     *         located there
     */
    public List<Finding> detect(MethodSource methods) {
        final CryptoCallIndex callIndex = CryptoCallIndex.of(methods, matcher);
        final List<Finding> findings = new ArrayList<>();
        for (CryptoApiCall root : callIndex.roots()) {
            use(root.site());
            final List<Detection> events = variants(root, callIndex);
            for (Detection d : events) {
                findings.add(new Finding(DetectionSite.of(root.site(), artifact), root.site(), d, events.size() > 1));
            }
            findings.addAll(resolved);
            resolved = new ArrayList<>();
        }
        return findings;
    }

    /**
     * Detects the findings of a source's methods as graphs of crypto objects, following the objects
     * between the methods and into the others the source has, e.g. callers in other JARs.
     *
     * @param methods the methods
     * @return the findings, by method, call site and then API; an occurrence in another artifact
     *         is located there
     */
    public List<FindingGraph> graphs(MethodSource methods) {
        final CryptoCallIndex callIndex = CryptoCallIndex.of(methods, matcher);
        final FindingGraphBuilder builder = new FindingGraphBuilder(callIndex, this::argument, artifact);
        final List<FindingGraph> findings = new ArrayList<>();
        for (CryptoApiCall root : callIndex.roots()) {
            use(root.site());
            findings.addAll(builder.build(root));
        }
        return findings;
    }

    /** What an argument of a call may be, for {@link #graphs}: as {@link #process} has it, without choosing. */
    private ArgumentValues argument(CryptoApiCall call, Arg arg, DetectionSite loc) {
        final CallSite cs = call.site();
        final ApiSpec spec = call.spec();
        final Flow.Values values = flow.values(cs, arg.index());
        final boolean[] unknownHere = new boolean[1];
        final Map<CodeLocation, OccurrenceMarks> marks = new HashMap<>();
        final List<Callers.Hit> hits = new ArrayList<>(values.fromCallers());
        hits.addAll(unresolved(values, loc, ALGORITHM.equals(arg.value().factory()), unknownHere, marks));
        for (Callers.Hit hit : hits) {
            if (hit.open()) {
                marks.merge(CodeLocations.of(hit.site()), new OccurrenceMarks(true, List.of()), OccurrenceMarks::merge);
            }
        }
        final List<CryptoEvent.Value> local = new ArrayList<>();
        if (values.local().isEmpty() && unknownHere[0]) {
            local.add(new CryptoEvent.Value(arg.value(), CryptoEvent.UNKNOWN_ALGORITHM, loc.withMarks(marks.get(loc.code()))));
        }
        for (Object constant : values.local()) {
            final Object c = registered(spec, spec.context(), arg, matcher.name(arg.value(), constant, registries), loc);
            if (c != null) {
                local.add(new CryptoEvent.Value(arg.value(), c, loc.withMarks(marks.get(loc.code()))));
            }
        }
        final List<CallerValue> fromCallers = new ArrayList<>(hits.size());
        for (Callers.Hit hit : hits) {
            final Callers.Site site = hit.site();
            if (reportedAtCaller(site)) {
                continue;
            }
            final CodeLocation code = CodeLocations.of(site);
            final DetectionSite at = new DetectionSite(site.file(), site.line(), site.signature(), site.name(), code,
                    marks.get(code));
            final Object c = hit.value() == CryptoEvent.UNKNOWN_ALGORITHM ? hit.value()
                    : registered(spec, spec.context(), arg, matcher.name(arg.value(), hit.value(), registries), at);
            if (c != null) {
                fromCallers.add(new CallerValue(site.call(), hit.route(),
                        new CryptoEvent.Value(arg.value(), c, at, hit.servedClass())));
            }
        }
        return new ArgumentValues(local, fromCallers);
    }

    /**
     * The JCA uses among the calls detected, in detection order: each root call to an engine
     * class's {@code getInstance}, once.
     *
     * @return the uses found by the {@link #graphs} and {@link #detect} calls so far
     */
    public List<JcaUse> uses() {
        return List.copyOf(uses);
    }

    /**
     * Records an argument's marks where its values are chosen, for the occurrences of the assets
     * they give, and returns where nothing is known about an algorithm: at the call, if its value is
     * nothing known and no constant is chosen there, and at each caller passing such a value or
     * method nothing calls, which take {@link CryptoEvent#UNKNOWN_ALGORITHM} as their value. The
     * call's values are open if its own value is, e.g. a runtime value on some path; an
     * algorithm's causes are recorded at each gap, another argument's, e.g. a key's bytes, only
     * where its constants are marked open.
     *
     * @param marks filled with the argument's marks by location
     * @return the caller sites with nothing known, as hits; the call itself is {@code atCall}
     */
    private List<Callers.Hit> unresolved(Flow.Values values, DetectionSite loc, boolean algorithm, boolean[] atCall,
            Map<CodeLocation, OccurrenceMarks> marks) {
        if (!values.local().isEmpty() && values.openAtCall()) {
            marks.merge(loc.code(), new OccurrenceMarks(true, List.of()), OccurrenceMarks::merge);
        }
        List<Callers.Hit> sites = List.of();
        for (Flow.Gap g : values.gaps()) {
            final CodeLocation where = g.at() == null ? loc.code() : CodeLocations.of(g.at());
            final boolean marked = algorithm || g.kind() == Flow.Kind.OPEN && (g.at() != null || !values.local().isEmpty());
            if (where != null && marked && !g.causes().isEmpty()) {
                final TreeSet<String> causes = new TreeSet<>();
                for (AVal.Unknown u : g.causes()) {
                    causes.add(render(u));
                }
                marks.merge(where, new OccurrenceMarks(false, List.copyOf(causes)), OccurrenceMarks::merge);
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
                sites.add(new Callers.Hit(CryptoEvent.UNKNOWN_ALGORITHM, g.at(), g.route(), null, false));
            }
        }
        return sites;
    }

    /**
     * A cause as the CBOM says it: {@code <kind> <detail> <method>:<line>}, the place left out where
     * there's none. One lost in another artifact is said where the occurrence's artifact calls or
     * reads it, the place in its own code, then {@code via} every place it was lost, in the
     * artifacts it was lost in, in the order causes have, separated by {@code ;}; the artifacts in
     * between are left out.
     */
    static String render(AVal.Unknown u) {
        final StringBuilder sb = new StringBuilder();
        append(sb, u);
        if (u.via() != null) {
            final Set<AVal.Unknown> lost = new TreeSet<>();
            lostIn(u.via(), lost);
            String sep = " via ";
            for (AVal.Unknown l : lost) {
                append(sb.append(sep), l);
                sep = "; ";
            }
        }
        return sb.toString();
    }

    /** The places causes were lost, through the artifacts in between. */
    private static void lostIn(Set<AVal.Unknown> via, Set<AVal.Unknown> lost) {
        for (AVal.Unknown v : via) {
            if (v.via() == null) {
                lost.add(v);
            } else {
                lostIn(v.via(), lost);
            }
        }
    }

    private static void append(StringBuilder sb, AVal.Unknown u) {
        sb.append(u.kind().label()).append(' ').append(u.detail());
        if (u.method() != null && !u.method().equals(u.detail())) {
            sb.append(' ').append(u.method());
            if (u.line() > 0) {
                sb.append(':').append(u.line());
            }
        }
    }

    /** Records a call to a JCA engine class's getInstance, with the names and providers it may take. */
    private void use(CallSite cs) {
        final String type = JcaUse.ENGINES.get(cs.owner());
        final CodeLocation at = artifact == null ? null : DetectionSite.of(cs, artifact).code();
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

    private List<Detection> variants(CryptoApiCall root, CryptoCallIndex callIndex) {
        final String file = file(root.site());
        final List<Reached> start = List.of(new Reached(root, CallChain.ROOT));
        multiValued = new LinkedHashMap<>();
        final Detection merged = Detection.of(root.spec(), root.spec().context(), file);
        process(merged, start, callIndex, Set.of());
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
        final List<Detection> events = new ArrayList<>();
        for (Map<Point, Object> c : combinations) {
            chosen = c;
            final Detection d = Detection.of(root.spec(), root.spec().context(), file);
            process(d, start, callIndex, Set.of());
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
     *        among them is a cycle between objects and isn't attached again, which is what bounds
     *        the tree
     */
    private void process(Detection store, List<Reached> calls, CryptoCallIndex callIndex, Set<CallSite> ancestors) {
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
            final DetectionSite loc = DetectionSite.of(cs, artifact(reached.call(), callIndex));
            Map<Integer, List<CryptoEvent.Value>> stated = Map.of();
            for (Arg arg : spec.args()) {
                final int k = arg.index();
                if (k >= cs.args().length) {
                    continue;
                }
                if (arg.value() != null) {
                    final Flow.Values values = flow.values(cs, k);
                    // an algorithm nothing is known about: an unknown one of the API's kind, where it's chosen
                    final boolean[] unknownHere = new boolean[1];
                    final Map<CodeLocation, OccurrenceMarks> marks = new HashMap<>();
                    final List<Callers.Hit> unknownAtCallers = unresolved(values, loc, ALGORITHM.equals(arg.value().factory()),
                            unknownHere, marks);
                    final DetectionSite here = loc.withMarks(marks.get(loc.code()));
                    Collection<Object> constants = values(cs, k, values.local());
                    if (constants.isEmpty() && unknownHere[0]) {
                        constants = List.of(CryptoEvent.UNKNOWN_ALGORITHM);
                    }
                    for (Object constant : constants) {
                        final Object c = constant == CryptoEvent.UNKNOWN_ALGORITHM ? constant
                                : registered(spec, context, arg, matcher.name(arg.value(), constant, registries), loc);
                        if (c == null) {
                            continue;
                        }
                        final CryptoEvent.Value v = new CryptoEvent.Value(arg.value(), c, here);
                        if (stated.isEmpty()) {
                            stated = new TreeMap<>();
                        }
                        stated.computeIfAbsent(k, i -> new ArrayList<>(1)).add(v);
                        if (arg.movedUnder() != null) {
                            store.attach(arg.movedUnder(),
                                    Detection.ofValue(spec, context, file, arg.movedUnder(), v));
                        }
                    }
                    fromCallers(spec, context, arg, cs, values.fromCallers(), callIndex, chain, marks);
                    fromCallers(spec, context, arg, cs, unknownAtCallers, callIndex, chain, marks);
                }
                if (arg.link()) {
                    follow(store, k, linked(cs, k, cs.args()[k], path, callIndex), arg.roles(), context, callIndex, chain);
                }
            }
            if (!spec.next().isEmpty() && cs.created() >= 0) {
                follow(store, -1, next(spec, cs, path, callIndex), spec.nextRoles(), context, callIndex, chain);
            }
            store.add(new CryptoEvent(spec, loc, stated, false));
        }
    }

    /**
     * The calls on the object a call creates that its spec lists as next, on a path: in the
     * spec's order, then call order, as translation attaches them in this order, e.g. a
     * signature's verify action before the parameters set on it.
     */
    private static List<Reached> next(ApiSpec spec, CallSite cs, CallChain path, CryptoCallIndex callIndex) {
        return callIndex.createdBy(cs, path).stream()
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
    private List<Reached> linked(CallSite cs, int index, AVal value, CallChain path, CryptoCallIndex callIndex) {
        final List<Alternative> alternatives = callIndex.alternatives(cs, value);
        if (!alternatives.isEmpty()) {
            return chosen(cs, index, value, path, callIndex, alternatives);
        }
        if (value.createdSites().size() < 2) {
            return callIndex.related(cs, value, path);
        }
        final Point point = new Point(cs, index, true);
        final Object origin = chosen.get(point);
        if (origin != null) {
            return callIndex.related(cs, Set.of((Integer) origin), value.params(), path);
        }
        if (multiValued != null) {
            final List<Object> objects = new ArrayList<>();
            for (int o : value.createdSites()) {
                if (!callIndex.related(cs, Set.of(o), 0, path).isEmpty()) {
                    objects.add(o);
                }
            }
            if (objects.size() > 1) {
                multiValued.putIfAbsent(point, objects);
            }
        }
        return callIndex.related(cs, value, path);
    }

    /**
     * The calls of the object a linking argument is, where it's a call's result that may be one of
     * several objects inside the method returning it, e.g. a getter's own key or a setter's: one
     * finding per object with calls to specified APIs, as for an argument that may be several
     * objects; the one, where only one has; none, where no choice is made.
     */
    private List<Reached> chosen(CallSite cs, int index, AVal value, CallChain path, CryptoCallIndex callIndex,
            List<Alternative> alternatives) {
        final Point point = new Point(cs, index, true);
        final Object chosenAlternative = chosen.get(point);
        if (chosenAlternative != null) {
            return callIndex.related(cs, value, path, alternatives.get((Integer) chosenAlternative));
        }
        final List<Object> options = new ArrayList<>();
        List<Reached> only = List.of();
        for (int i = 0; i < alternatives.size(); i++) {
            final List<Reached> calls = callIndex.related(cs, value, path, alternatives.get(i));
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
        return callIndex.related(cs, value, path);
    }

    /**
     * Attaches the related calls to the parent, one child event per API, holding all its
     * calls, as rule trees held all calls of a rule.
     */
    private void follow(Detection parent, int index, List<Reached> related, List<Role> roles, Context parentContext,
            CryptoCallIndex callIndex, Set<CallSite> ancestors) {
        related = related.stream().filter(r -> !ancestors.contains(r.call().site())).toList();
        if (related.isEmpty()) {
            return;
        }
        // one child event per API and source file, holding all its calls there, as rule trees
        // held all calls of a rule; calls in other files are events of their own file
        final Map<ApiSpec, Map<String, List<Reached>>> byApi = new LinkedHashMap<>();
        for (Reached r : related) {
            byApi.computeIfAbsent(r.call().spec(), k -> new LinkedHashMap<>())
                    .computeIfAbsent(file(r.call(), callIndex), k -> new ArrayList<>()).add(r);
        }
        byApi.forEach((spec, byFile) -> byFile.forEach((file, calls) -> {
            final Detection child = Detection.of(spec, role(roles, parentContext, spec), file);
            parent.attach(index, child);
            process(child, alternative(calls), callIndex, ancestors);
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
    private String file(CryptoApiCall call, CryptoCallIndex callIndex) {
        final ArtifactCoordinates in = callIndex.artifact(call);
        return in == null ? file(call.site()) : in.path() + "/" + call.site().sourceFile();
    }

    /** The artifact a call is in: the JAR's, unless it was reached in another. */
    private ArtifactCoordinates artifact(CryptoApiCall call, CryptoCallIndex callIndex) {
        final ArtifactCoordinates in = callIndex.artifact(call);
        return in == null ? artifact : in;
    }

    /**
     * The context a linked object plays its role in.
     *
     * @param roles the roles of the link: the linking argument's or the next calls'
     * @param parent the context of the event linking it
     * @param linked the spec of the API that created the linked object
     * @return the first role that applies under the parent's context and to the linked API, else
     *         the linked API's own context
     */
    public static Context role(List<Role> roles, Context parent, ApiSpec linked) {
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
    private Object registered(ApiSpec spec, Context context, Arg arg, Object name, DetectionSite loc) {
        final String type = arg.value() == null ? null : arg.value().registered();
        if (type == null || !(name instanceof String s)) {
            return name;
        }
        final List<String> others = registries.registered(type, s);
        if (others.isEmpty()) {
            return name;
        }
        final Detection probe = Detection.of(spec, context, loc.file());
        final List<String> candidates = new ArrayList<>(List.of(s));
        candidates.addAll(others);
        for (String candidate : candidates) {
            if (understood.test(probe, new CryptoEvent.Value(arg.value(), candidate, loc))) {
                return candidate;
            }
        }
        return name;
    }

    private void fromCallers(ApiSpec spec, Context context, Arg arg, CallSite cs,
            List<Callers.Hit> hits, CryptoCallIndex callIndex, Set<CallSite> chain, Map<CodeLocation, OccurrenceMarks> marks) {
        final int index = arg.movedUnder() != null ? arg.movedUnder() : arg.index();
        // the values a caller passes are open if any it passes may be something else
        for (Callers.Hit hit : hits) {
            if (hit.open()) {
                marks.merge(CodeLocations.of(hit.site()), new OccurrenceMarks(true, List.of()), OccurrenceMarks::merge);
            }
        }
        for (Callers.Hit hit : hits) {
            final Callers.Site site = hit.site();
            if (reportedAtCaller(site)) {
                continue;
            }
            final CodeLocation code = CodeLocations.of(site);
            final DetectionSite at = new DetectionSite(site.file(), site.line(), site.signature(), site.name(), code,
                    marks.get(code));
            final Object c = hit.value() == CryptoEvent.UNKNOWN_ALGORITHM ? hit.value()
                    : registered(spec, context, arg, matcher.name(arg.value(), hit.value(), registries), at);
            if (c == null) {
                continue;
            }
            final Detection d = Detection.ofValue(spec, context, site.file(), index,
                    new CryptoEvent.Value(arg.value(), c, at));
            // the object as the caller passing the value receives it, e.g. the cipher a
            // helper creates with the caller's name, initialized there with the caller's key
            if (!spec.next().isEmpty() && cs.created() >= 0) {
                callIndex.call(cs, site.callerMethod(), site.line(),
                        Objects.equals(site.artifact(), artifact) ? null : site.artifact())
                        .ifPresent(caller -> follow(d, -1,
                                next(spec, cs, CallChain.ROOT.enter(caller), callIndex), spec.nextRoles(), context, callIndex,
                                chain));
            }
            resolved.add(new Finding(at, cs, d, true, hit.servedClass()));
        }
    }
}
