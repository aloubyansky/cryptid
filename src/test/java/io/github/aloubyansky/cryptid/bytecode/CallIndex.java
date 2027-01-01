package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.Limit;
import io.github.aloubyansky.cryptid.Limits;
import io.github.aloubyansky.cryptid.program.Calls;
import io.github.aloubyansky.cryptid.program.ClassInfo;
import io.github.aloubyansky.cryptid.program.Hierarchy;
import io.github.aloubyansky.cryptid.program.JarModels;

/**
 * The reference for {@link DemandCallIndex}, in the tests only: the index of the calls into the
 * analyzed classes of all artifacts, filled by interpreting every method of every artifact, as
 * phase A did before detection-driven analysis (docs/foundation.md). Resolves values passed into
 * a method from its callers, within an artifact and across artifacts, through {@link
 * MethodInputResolver}.
 *
 * <p>
 * It records, for every call to a method of an analyzed class, the constants and parameter
 * provenance of its {@code String} and {@code int} arguments, the types whose values the detection
 * rules turn into algorithm names and sizes. When a crypto API argument comes from a parameter of
 * the enclosing method, {@link #resolve} walks up the callers: a caller passing a constant yields
 * that constant, located at the caller's call site; a caller passing its own parameter is followed
 * further up. This is what sonar-cryptography's hooks did within one scan.
 *
 * <p>
 * Calls are matched by the method they invoke, resolved to its declaring class along the
 * superclass chain, then the interfaces for default methods. Calls through a supertype reach its
 * overrides: resolving {@code C.m} also takes the calls to {@code T.m} for every supertype {@code
 * T} of {@code C} declaring {@code m}, interfaces included. This over-approximates, since such a
 * call may dispatch to another implementation.
 *
 * <p>
 * Thread-safe while filling ({@link #addClasses}, {@link #addCalls}); call {@link #finish} once
 * before {@link #resolve}.
 */
public final class CallIndex implements CallResolver {

    /** What a caller computes or chooses by what it's given isn't followed. */
    private static final Interpreted NOTHING_INTERPRETED = new Interpreted() {
        private final LimitMeter limits = new LimitMeter(Limits.defaults());

        @Override
        public <T> Optional<T> ask(Supplier<T> question) {
            return Optional.of(question.get());
        }

        @Override
        public void leaveOpen() {
            throw new IllegalStateException();
        }

        @Override
        public LimitMeter limits() {
            return limits;
        }

        @Override
        public List<CallSite> callsGiven(String method, MethodInput input, Set<Limit> reached) {
            return null;
        }

        @Override
        public MethodInterpreter.GivenOnes objectsUsed(String method) {
            return MethodInterpreter.GivenOnes.NONE;
        }

        @Override
        public Map<String, Set<AVal.Alloc>> objectsOf(AVal value, MethodInput given) {
            return null;
        }

        @Override
        public Map<String, Set<AVal.Alloc>> eachOf(AVal value, String method, MethodInput given) {
            return null;
        }

        @Override
        public Set<Object> constantsOf(AVal value) {
            return value.exactConsts();
        }
    };

    private final Set<String> analyzedClasses;
    private final Hierarchy hierarchy;
    private final Calls calls;
    /** Answers for the program's objects, if there's an index of the whole program behind this one. */
    private DemandCallIndex whole;
    /** Else, what the objects of the artifacts recorded hold. */
    private final StoresAtCalls stores;
    private final Map<String, List<Site>> byInvoked = new ConcurrentHashMap<>();
    private Map<String, List<Site>> byDeclaring;
    private MethodInputResolver constants;
    private int round = -1;
    private final Map<String, List<Call>> callsByInvoked = new ConcurrentHashMap<>();
    private Map<String, List<Call>> callsByDeclaring;
    /** The calls recorded, by their sites, without an index of the whole program behind this one. */
    private final Map<Integer, Call> bySite = new ConcurrentHashMap<>();

    /**
     * Creates an empty index.
     *
     * @param analyzedClasses internal names of all classes of all artifacts; only calls to these
     *        are indexed
     */
    public CallIndex(Set<String> analyzedClasses) {
        this(analyzedClasses, new Hierarchy());
    }

    /**
     * Creates an empty index over a class table.
     *
     * @param analyzedClasses internal names of all classes of all artifacts; only calls to these
     *        are indexed
     * @param hierarchy the class table, shared with the call graph and complete before {@link
     *        #finish}
     */
    public CallIndex(Set<String> analyzedClasses, Hierarchy hierarchy) {
        this.analyzedClasses = analyzedClasses;
        this.hierarchy = hierarchy;
        this.calls = new Calls(hierarchy);
        this.stores = new StoresAtCalls(new ProgramHeap(new LimitMeter(Limits.defaults())), calls, null, null, m -> true);
    }

    /**
     * Records the classes of an artifact.
     *
     * @param infos class infos by internal name
     */
    public void addClasses(Map<String, ClassInfo> infos) {
        hierarchy.add(infos);
    }

    /**
     * Records the classes of an artifact; of a class in several artifacts, the one of the
     * artifact whose path sorts first is kept.
     *
     * @param artifact the artifact path, e.g. {@code g/a/v}
     * @param infos class infos by internal name
     */
    public void addClasses(String artifact, Map<String, ClassInfo> infos) {
        hierarchy.add(artifact, infos);
    }

    /**
     * The classes recorded with {@link #addClasses}.
     *
     * @return the class hierarchy, shared with the call graph
     */
    public Hierarchy hierarchy() {
        return hierarchy;
    }

    /**
     * Records the calls of an artifact's methods into analyzed classes whose {@code String} or
     * {@code int} arguments carry constants or parameter provenance.
     *
     * @param methods the artifact's methods with their call sites
     * @param locationPrefix the artifact path, prepended to source files
     */
    public void addCalls(List<MethodResult> methods, String locationPrefix) {
        addCalls(methods, null, locationPrefix);
    }

    /**
     * Records the calls of an artifact's methods into analyzed classes whose {@code String} or
     * {@code int} arguments carry constants or parameter provenance.
     *
     * @param methods the artifact's methods with their call sites
     * @param artifact the artifact, or {@code null} if not known
     * @param locationPrefix the artifact path, prepended to source files
     */
    public void addCalls(List<MethodResult> methods, ArtifactCoordinates artifact, String locationPrefix) {
        final String prefix = locationPrefix.isEmpty() ? "" : locationPrefix + "/";
        final Map<String, List<Call>> localCalls = new HashMap<>();
        final Map<String, List<Site>> local = new HashMap<>();
        // fields of objects expanded through the calls on them in the artifact, as DemandCallIndex does
        final ObjectFieldResolver objects = new ObjectFieldResolver(this);
        // all of them before any is asked for: a call's objects may be given values by a later one
        for (MethodResult m : methods) {
            for (CallSite cs : m.calls()) {
                bySite.put(cs.id(), new Call(m, cs, artifact, prefix));
            }
        }
        for (MethodResult m : methods) {
            for (CallSite cs : m.calls()) {
                final Call call = new Call(m, cs, artifact, prefix);
                if (!analyzedClasses.contains(cs.owner)) {
                    continue;
                }
                localCalls.computeIfAbsent(cs.owner + "." + cs.name + cs.descriptor, k -> new ArrayList<>())
                        .add(call);
                final Site site = Callers.site(call, objects);
                if (site != null) {
                    local.computeIfAbsent(cs.owner + "." + cs.name + cs.descriptor, k -> new ArrayList<>()).add(site);
                }
            }
        }
        localCalls.forEach((key, calls) -> callsByInvoked.merge(key, calls, (a, b) -> {
            final List<Call> all = new ArrayList<>(a);
            all.addAll(b);
            return all;
        }));
        // ConcurrentHashMap.merge is atomic per key
        local.forEach((key, sites) -> byInvoked.merge(key, sites, (a, b) -> {
            final List<Site> all = new ArrayList<>(a);
            all.addAll(b);
            return all;
        }));
    }

    /**
     * Records the calls of all methods of an artifact, interpreted by an index of its own.
     *
     * @param whole interprets the methods; asked for all of every artifact, not used for questions
     * @param models the classes of the artifact
     * @param artifact the artifact
     * @return the artifact's methods, interpreted
     */
    public List<MethodResult> addAll(DemandCallIndex whole, JarModels models, ArtifactCoordinates artifact) {
        this.whole = whole;
        final Set<String> all = new HashSet<>();
        models.methods(null, all::add);
        final List<MethodResult> methods = Asked.of(whole, () -> whole.closure(artifact.path(), all)).methods();
        addCalls(methods, artifact, artifact.path());
        return methods;
    }

    /**
     * Groups the recorded calls by the method they reach, resolving each invoked method to its
     * declaring class along the superclass chain.
     */
    public void finish() {
        final Map<String, List<Site>> result = new HashMap<>();
        byInvoked.forEach(
                (key, sites) -> result.computeIfAbsent(hierarchy.declaring(key), k -> new ArrayList<>()).addAll(sites));
        // artifacts are indexed in parallel: order the sites, so values resolve in the same order in every run
        result.values().forEach(sites -> sites.sort(Site.ORDER));
        byDeclaring = result;
        final Map<String, List<Call>> found = new HashMap<>();
        callsByInvoked.forEach((key, c) -> found.computeIfAbsent(hierarchy.declaring(key), k -> new ArrayList<>()).addAll(c));
        found.values().forEach(c -> c.sort(Call.ORDER));
        callsByDeclaring = found;
        constants = constantsOf(whole == null ? NOTHING_INTERPRETED : whole.interpreted());
    }

    private MethodInputResolver constantsOf(Interpreted methods) {
        return new MethodInputResolver(methods, calls, this, source -> byDeclaring.getOrDefault(source, List.of()));
    }

    /** What callers pass, as of the last round of the index behind this one. */
    private synchronized MethodInputResolver constants() {
        if (round != whole.rounds()) {
            round = whole.rounds();
            constants = constantsOf(whole.interpreted());
        }
        return constants;
    }

    @Override
    public List<Hit> resolve(String method, long params, String on, Gaps gaps) {
        if (whole == null) {
            return constants.resolve(method, params, on, gaps);
        }
        final Gaps[] found = new Gaps[1];
        final List<Hit> hits = Asked.of(whole, () -> {
            // of the last round only
            found[0] = new Gaps();
            return constants().resolve(method, params, on, found[0]);
        });
        if (gaps != null) {
            found[0].list().forEach(gaps::add);
            gaps.limited(found[0].limits());
        }
        return hits;
    }

    @Override
    public Selected select(String method, long selectors, Set<Object> consts, boolean open, CallSite call, int arg) {
        return whole == null ? constants.select(method, selectors, consts, open, call, arg)
                : Asked.of(whole, () -> constants().select(method, selectors, consts, open, call, arg));
    }

    @Override
    public List<Hit> resolveSelected(String method, long params, long selectors, CallSite call, int arg, Gaps gaps) {
        return whole == null ? constants.resolveSelected(method, params, selectors, call, arg, gaps)
                : Asked.of(whole, () -> constants().resolveSelected(method, params, selectors, call, arg, gaps));
    }

    @Override
    public Set<AVal.StoredParam> storedSelected(String method, long selectors, CallSite call, int arg) {
        return whole == null ? constants.storedSelected(method, selectors, call, arg)
                : Asked.of(whole, () -> constants().storedSelected(method, selectors, call, arg));
    }

    @Override
    public Selected selectRows(String method, long selectors, CallSite call, int arg) {
        return whole == null ? constants.selectRows(method, selectors, call, arg)
                : Asked.of(whole, () -> constants().selectRows(method, selectors, call, arg));
    }

    @Override
    public List<Hit> resolveOnReceiver(String method, AVal.StoredParam stored, Gaps gaps) {
        if (whole == null) {
            return CallResolver.super.resolveOnReceiver(method, stored, gaps);
        }
        final Gaps[] found = new Gaps[1];
        final List<Hit> hits = Asked.of(whole, () -> {
            // of the last round only
            found[0] = new Gaps();
            return whole.resolveOnReceiver(method, stored, found[0]);
        });
        found[0].list().forEach(gaps::add);
        return hits;
    }

    /**
     * Interprets all methods of an only artifact, its classes recorded, and records their calls and stores.
     *
     * @param analyzer its analysis
     * @return its methods, interpreted
     */
    public List<MethodResult> addOnly(Analyzer analyzer) {
        analyzer.keepLatest();
        final List<MethodResult> methods = analyzer.analyze();
        addStores(analyzer);
        addCalls(methods, "");
        finish();
        return methods;
    }

    /**
     * Records what an artifact's methods store, for questions about its objects.
     *
     * @param analyzer its analysis, having kept its interpretations ({@link Analyzer#keepLatest})
     */
    public void addStores(Analyzer analyzer) {
        stores.add(analyzer.objects(), analyzer.takeLatest());
        stores.settle();
    }

    @Override
    public ObjectSetup givenTo(AVal.StoredParam stored, int object) {
        return whole != null ? Asked.of(whole, () -> whole.givenTo(stored, object))
                : stores.givenTo(stored, object,
                        Comparator.comparing(ProgramHeap.Giver::method).thenComparingInt(ProgramHeap.Giver::at));
    }

    @Override
    public Call callAt(int site) {
        return whole == null ? bySite.get(site)
                : Asked.of(whole, () -> Optional.ofNullable(whole.callAt(site))).orElse(null);
    }

    @Override
    public String declared(String named) {
        return calls.declared(named);
    }

    @Override
    public List<Call> callsReaching(String method) {
        return Facts.reaching(calls, source -> callsByDeclaring.getOrDefault(source, List.of()), method);
    }

    @Override
    public Hierarchy.View view(String artifact) {
        return hierarchy.view(List.of(artifact));
    }

    /**
     * Returns the number of indexed call sites, for logging.
     *
     * @return the number of call sites
     */
    public int size() {
        return byInvoked.values().stream().mapToInt(List::size).sum();
    }
}
