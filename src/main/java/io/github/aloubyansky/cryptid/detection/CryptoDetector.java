package io.github.aloubyansky.cryptid.detection;

import java.lang.constant.MethodTypeDesc;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.BiPredicate;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.CodeLocation;
import io.github.aloubyansky.cryptid.Limit;
import io.github.aloubyansky.cryptid.OccurrenceMarks;
import io.github.aloubyansky.cryptid.bytecode.AVal;
import io.github.aloubyansky.cryptid.bytecode.CallResolver;
import io.github.aloubyansky.cryptid.bytecode.CallSite;
import io.github.aloubyansky.cryptid.bytecode.Flow;
import io.github.aloubyansky.cryptid.bytecode.Gap;
import io.github.aloubyansky.cryptid.bytecode.Hit;
import io.github.aloubyansky.cryptid.bytecode.MethodResult;
import io.github.aloubyansky.cryptid.bytecode.Site;
import io.github.aloubyansky.cryptid.detection.CryptoCallIndex.CryptoApiCall;
import io.github.aloubyansky.cryptid.detection.FindingBuilder.ArgumentValues;
import io.github.aloubyansky.cryptid.detection.FindingBuilder.CallerValue;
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
 * Detects the uses of crypto APIs in the methods of an artifact from the API specs: each call to an API
 * that reports on its own gives a {@link Finding}, the object it creates with the objects linked to
 * it, which {@link FindingBuilder} follows with a {@link CryptoCallIndex}. The values of arguments,
 * and those callers pass, are the {@link Flow}'s; this class says what each is to the spec, and
 * where, and what isn't known.
 */
public final class CryptoDetector {

    private final CryptoApiMatcher matcher;
    private final Types types;
    private final ArtifactCoordinates artifact;
    private final Flow flow;
    private final RegistryNames registries;
    /** Whether the model reads a value added to an event, for choosing among the registered names of a service. */
    private final BiPredicate<ApiSpec, CryptoEvent.Value> understood;

    /**
     * The value factories of arguments saying what the object is, an algorithm's name or a key store's type: an unknown one is
     * said.
     */
    private static final Set<String> IDENTIFYING = Set.of("AlgorithmFactory", "KeyStoreTypeFactory");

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
            RegistryNames registries, BiPredicate<ApiSpec, CryptoEvent.Value> understood) {
        this.registries = registries;
        this.understood = understood;
        this.matcher = matcher;
        this.types = types;
        this.artifact = artifact;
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
    public boolean mayDetect(MethodResult method) {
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
     * Starts detecting the findings of methods of the artifact as graphs of crypto objects, following the
     * objects between the methods and to callers in other artifacts.
     *
     * @param methods the methods
     * @param followed the artifact's methods objects are followed through, {@code owner.name+descriptor}: these, and
     *        helpers passing an object on that call no specified API themselves
     * @param program gives these helpers' interpretations, and the callers
     * @return the detection, nothing found yet
     */
    public Detection detect(List<MethodResult> methods, Set<String> followed, CallResolver program) {
        final CryptoCallIndex callIndex = new CryptoCallIndex(methods, followed, program, types, artifact, matcher);
        return new Detection(callIndex.roots().stream().filter(root -> !passedOn(root)).toList(),
                new FindingBuilder(callIndex, this::argument));
    }

    /**
     * The detection in a set of methods: a question for each call reported on its own, answered at
     * once or, where it needs methods not interpreted yet, when asked again after they are. Not
     * thread-safe, but may be asked by one thread after another.
     */
    public final class Detection {

        /**
         * What a call gives.
         *
         * @param use the JCA use it is, or {@code null}
         * @param findings its findings
         */
        private record Found(JcaUse use, List<Finding> findings) {
        }

        private final List<CryptoApiCall> roots;
        private final FindingBuilder builder;
        /** By the calls' positions, what they give; {@code null} while not known. */
        private final Found[] found;

        private Detection(List<CryptoApiCall> roots, FindingBuilder builder) {
            this.roots = roots;
            this.builder = builder;
            this.found = new Found[roots.size()];
        }

        /**
         * Asks what the calls without an answer yet give, all of them, also after one has none: what
         * they need is then interpreted together.
         *
         * @param values answers questions about values, as this detector's flow does
         * @return {@code true} if every call has its answer
         */
        public boolean proceed(CallResolver values) {
            boolean all = true;
            for (int i = 0; i < found.length; i++) {
                if (found[i] == null) {
                    final CryptoApiCall root = roots.get(i);
                    found[i] = values.ask(() -> new Found(use(root.site()), builder.build(root))).orElse(null);
                    all &= found[i] != null;
                }
            }
            return all;
        }

        /**
         * The findings, once every call has its answer.
         *
         * @return the findings, by method, call site and then API; an occurrence in another artifact
         *         is located there
         */
        public List<Finding> findings() {
            return Arrays.stream(found).flatMap(f -> f.findings().stream()).toList();
        }

        /**
         * The JCA uses among the calls, once every call has its answer: each root call to an engine
         * class's {@code getInstance}, once.
         *
         * @return the uses, in the order of the calls
         */
        public List<JcaUse> uses() {
            final Map<CodeLocation, JcaUse> uses = new LinkedHashMap<>();
            for (Found f : found) {
                if (f.use() != null) {
                    uses.putIfAbsent(f.use().at(), f.use());
                }
            }
            return List.copyOf(uses.values());
        }
    }

    /**
     * Whether a call is in a method implementing the API it calls, for another object: a wrapper's,
     * e.g. Netty's LazyX509Certificate.verify calling verify of the certificate it reads when first
     * used. The use is that of the wrapper's callers, whose calls match the API too. A constructor
     * calling another is no wrapper.
     */
    private boolean passedOn(CryptoApiCall call) {
        final CallSite cs = call.site();
        if (cs.isStatic() || cs.name().equals("<init>")) {
            return false;
        }
        final String in = cs.method();
        final int descriptor = in.indexOf('(');
        final int name = in.lastIndexOf('.', descriptor);
        return in.regionMatches(name + 1, cs.name(), 0, cs.name().length()) && name + 1 + cs.name().length() == descriptor
                && matcher.match(new CalledMethod.Named(in.substring(0, name), cs.name(), in.substring(descriptor), false),
                        types).contains(call.spec());
    }

    /** What an argument of a call may be, chosen in its method and by callers. */
    private ArgumentValues argument(CryptoApiCall call, Arg arg, DetectionSite loc) {
        final CallSite cs = call.site();
        final ApiSpec spec = call.spec();
        final Flow.Values values = flow.values(cs, arg.index());
        final boolean[] unknownHere = new boolean[1];
        final Map<CodeLocation, OccurrenceMarks> marks = new HashMap<>();
        final List<Hit> hits = new ArrayList<>(values.fromCallers());
        hits.addAll(unresolved(values, loc, IDENTIFYING.contains(arg.value().factory()), unknownHere, marks));
        final OccurrenceMarks limited = OccurrenceMarks.limited(values.limits());
        if (!limited.isEmpty() && (!values.local().isEmpty() || unknownHere[0])) {
            marks.merge(loc.code(), limited, OccurrenceMarks::merge);
        }
        for (Hit hit : hits) {
            if (!limited.isEmpty()) {
                marks.merge(CodeLocations.of(hit.site()), limited, OccurrenceMarks::merge);
            }
            if (hit.open()) {
                marks.merge(CodeLocations.of(hit.site()), new OccurrenceMarks(true, List.of()), OccurrenceMarks::merge);
            }
        }
        final List<CryptoEvent.Value> local = new ArrayList<>();
        // what the callers picking a row don't have
        final List<CryptoEvent.Value> anyRow = values.rowsPicked() ? new ArrayList<>() : local;
        if (values.local().isEmpty() && unknownHere[0]) {
            anyRow.add(new CryptoEvent.Value(arg.value(), CryptoEvent.UNKNOWN_ALGORITHM, loc.withMarks(marks.get(loc.code()))));
        }
        for (Object constant : values.local()) {
            final Object c = registered(spec, arg, matcher.name(arg.value(), constant, registries), loc);
            if (c != null) {
                local.add(new CryptoEvent.Value(arg.value(), c, loc.withMarks(marks.get(loc.code()))));
            }
        }
        final List<CallerValue> fromCallers = new ArrayList<>(hits.size());
        for (Hit hit : hits) {
            final Site site = hit.site();
            if (reportedAtCaller(site)) {
                continue;
            }
            final CodeLocation code = CodeLocations.of(site);
            final DetectionSite at = new DetectionSite(site.file(), site.line(), site.signature(), site.name(), code,
                    marks.get(code));
            final Object c = hit.value() == CryptoEvent.UNKNOWN_ALGORITHM ? hit.value()
                    : registered(spec, arg, matcher.name(arg.value(), hit.value(), registries), at);
            if (c == null) {
                continue;
            }
            final CryptoEvent.Value value = new CryptoEvent.Value(arg.value(), c, at, hit.servedClass());
            if (hit.row() == null) {
                fromCallers.add(new CallerValue(site.call(), hit.chain(), value));
            } else if (hit.row().by() == null) {
                // looked up in the call's method: its alternatives, each located where its row is made
                anyRow.add(value);
            } else {
                fromCallers.add(new CallerValue(hit.row().by().call(), hit.chain(), value));
            }
        }
        return new ArgumentValues(local, fromCallers, anyRow == local ? List.of() : anyRow);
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
    private List<Hit> unresolved(Flow.Values values, DetectionSite loc, boolean algorithm, boolean[] atCall,
            Map<CodeLocation, OccurrenceMarks> marks) {
        if (!values.local().isEmpty() && values.openAtCall()) {
            marks.merge(loc.code(), new OccurrenceMarks(true, List.of()), OccurrenceMarks::merge);
        }
        List<Hit> sites = List.of();
        for (Gap g : values.gaps()) {
            final CodeLocation where = g.at() == null ? loc.code() : CodeLocations.of(g.at());
            final boolean marked = algorithm || g.kind() == Gap.Kind.OPEN && (g.at() != null || !values.local().isEmpty());
            if (where != null && marked && !g.causes().isEmpty()) {
                final TreeSet<String> causes = new TreeSet<>();
                final Set<Limit> limits = EnumSet.noneOf(Limit.class);
                for (AVal.Unknown u : g.causes()) {
                    causes.add(render(u));
                    if (u.kind() == AVal.Cause.LIMIT) {
                        Limit.of(u.detail()).ifPresent(limits::add);
                    }
                }
                marks.merge(where, new OccurrenceMarks(false, List.copyOf(causes)).merge(OccurrenceMarks.limited(limits)),
                        OccurrenceMarks::merge);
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
                sites.add(new Hit(CryptoEvent.UNKNOWN_ALGORITHM, g.at(), g.chain(), g.servedClass(), false));
            }
        }
        return sites;
    }

    /**
     * A cause as the CBOM says it: {@code <kind> <detail> <method>:<line>}, the place left out where
     * there's none.
     */
    static String render(AVal.Unknown u) {
        final StringBuilder sb = new StringBuilder();
        append(sb, u);
        return sb.toString();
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

    /** A call to a JCA engine class's getInstance, with the names and providers it may take; {@code null} for another. */
    private JcaUse use(CallSite cs) {
        final String type = JcaUse.ENGINES.get(cs.owner());
        final CodeLocation at = artifact == null ? null : DetectionSite.of(cs, artifact).code();
        if (type == null || at == null || !cs.name().equals("getInstance") || !cs.isStatic() || cs.args().length == 0) {
            return null;
        }
        final List<String> params = MethodTypeDesc.ofDescriptor(cs.descriptor()).parameterList().stream()
                .map(d -> d.descriptorString()).toList();
        if (!params.get(0).equals("Ljava/lang/String;")) {
            return null;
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
        return new JcaUse(type, Collections.unmodifiableSet(names), Collections.unmodifiableSet(providers), at);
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
    private boolean reportedAtCaller(Site site) {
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
    private Object registered(ApiSpec spec, Arg arg, Object name, DetectionSite loc) {
        final String type = arg.value() == null ? null : arg.value().registered();
        if (type == null || !(name instanceof String s)) {
            return name;
        }
        final List<String> others = registries.registered(type, s);
        if (others.isEmpty()) {
            return name;
        }
        final List<String> candidates = new ArrayList<>(List.of(s));
        candidates.addAll(others);
        for (String candidate : candidates) {
            if (understood.test(spec, new CryptoEvent.Value(arg.value(), candidate, loc))) {
                return candidate;
            }
        }
        return name;
    }

}
