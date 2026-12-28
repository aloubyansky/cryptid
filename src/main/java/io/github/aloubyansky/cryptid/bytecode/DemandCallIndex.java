package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.Function;
import java.util.function.Predicate;

import io.github.aloubyansky.cryptid.program.CallGraph;
import io.github.aloubyansky.cryptid.program.CalledMethod;
import io.github.aloubyansky.cryptid.program.ClassInfo;
import io.github.aloubyansky.cryptid.program.Hierarchy;
import io.github.aloubyansky.cryptid.program.Program;

/**
 * Resolves the values of a method's parameters from its callers, finding the callers in the call
 * graph and interpreting them on demand: in each artifact containing a caller's class, the
 * closure of the callers asked about there ({@link Analyzer#closure}), which gives them the values
 * interpreting the whole artifact would. The call sites found are those interpreting every method
 * of every artifact gives, which the tests check against an index of them; but only the callers
 * asked about are interpreted.
 *
 * <p>
 * Thread-safe. Interpretations, and the classes of the artifacts interpreted in, are kept for
 * the life of the index.
 */
public final class DemandCallIndex implements CallResolver {

    private final Program program;
    private final Set<String> analyzedClasses;
    private final Hierarchy hierarchy;
    private final CallGraph graph;

    /** declaring method key -> the call sites reaching it, in {@link Callers#SITE_ORDER} */
    private final Map<String, List<Callers.Site>> sites = new ConcurrentHashMap<>();
    /** method, by its declaring key -> the calls reaching it, with their callers' analyses */
    private final Map<String, List<Callers.Call>> calls = new ConcurrentHashMap<>();
    /** artifact path -> method key -> its interpretation there */
    private final Map<String, Map<String, Analyzer.MethodResult>> interpreted = new ConcurrentHashMap<>();
    /** artifact path -> latest {@link ObjectCalls} built over its interpreted methods */
    private final Map<String, CachedObjects> objectCalls = new ConcurrentHashMap<>();
    /** artifact path -> its analyzer, as workers drive it */
    private final Map<String, Workers.Site> analyses = new ConcurrentHashMap<>();
    /** Interprets in the sites, and tells questions when they're answered. */
    private final Workers workers = new Workers();
    /** method of an artifact -> its summary as published to readers in other artifacts */
    private final Map<Node, Published<ExternalReturns.Summary>> published = new ConcurrentHashMap<>();
    /** static field of an artifact -> its value as published to readers in other artifacts */
    private final Map<Node, Published<AVal.Passed>> publishedFields = new ConcurrentHashMap<>();
    private final AtomicLong summarized = new AtomicLong();
    /** The calls whose order is recorded, as an artifact sees them, see {@link Analyzer#recordOrderOf}. */
    private final Function<Program.Artifact, Predicate<CallSite>> orderOf;
    /** Held by one evaluation of selected constants at a time, see {@link #evaluate}. */
    private final Object evaluations = new Object();
    private final AtomicLong nanos = new AtomicLong();
    private final LongAdder otherWays = new LongAdder();
    private final SiteIds siteIds = new SiteIds();

    /**
     * Creates an index over a program.
     *
     * @param program the program, open for as long as the index is asked
     * @param orderOf the calls whose order in their method is recorded ({@link CallSite#ordered}),
     *        as an artifact sees them; {@code null} for an artifact for none. Asked once per
     *        artifact, and what it gives by one thread at a time.
     */
    public DemandCallIndex(Program program, Function<Program.Artifact, Predicate<CallSite>> orderOf) {
        this.program = program;
        this.analyzedClasses = program.classNames();
        this.hierarchy = program.classes();
        this.graph = program.calls();
        this.orderOf = orderOf;
    }

    @Override
    public <K> Map<K, Set<String>> methodsCalling(String artifact, Map<K, Predicate<CalledMethod>> tests) {
        final Analyzer analyzer = analyzer(artifact);
        synchronized (analyzer) {
            return analyzer.methodsCalling(tests);
        }
    }

    @Override
    public Closure closure(String artifact, Set<String> methods) {
        final Map<String, Analyzer.MethodResult> done = interpret(artifact, List.copyOf(methods));
        final Analyzer analyzer = analyzer(artifact);
        final Closure closure;
        synchronized (analyzer) {
            closure = analyzer.closureResults(methods);
        }
        // the interpretations callers are found in, not equal ones another question may have made since:
        // a value's route is calls of theirs, compared by identity
        final List<Analyzer.MethodResult> kept = new ArrayList<>(closure.methods().size());
        for (Analyzer.MethodResult m : closure.methods()) {
            kept.add(done.merge(m.method(), m, (known, latest) -> known == EMPTY ? latest : known));
        }
        return new Closure(kept, closure.failedMethods(), closure.unknownOriginReads());
    }

    /** The analyzer of an artifact of the program, its classes read if they aren't yet. */
    Analyzer analyzer(String artifact) {
        final Workers.Site site = site(artifact);
        if (site == null) {
            throw new IllegalArgumentException("Not an artifact of the program: " + artifact);
        }
        return site.analyzer;
    }

    @Override
    public List<Callers.Hit> resolve(String method, long params, Flow.Gaps gaps) {
        return Callers.resolve(hierarchy, this::sitesOf, method, params, gaps, otherWays);
    }

    @Override
    public Callers.Selected select(String method, long selectors, Set<Object> consts, boolean open, CallSite call, int arg,
            String artifact) {
        if (call.index < 0) {
            return Callers.select(hierarchy, this::sitesOf, method, selectors, consts, open);
        }
        return Callers.select(hierarchy, this::sitesOf, method, selectors, consts, open,
                (top, params, below) -> evaluate(top, params, below, artifact, method, call.index, arg), otherWays);
    }

    /**
     * What a caller's constants give the argument of a call: the methods from the one the caller
     * calls down to the call's interpreted with the constants each is passed, one evaluation at a
     * time, since an evaluation interprets in several artifacts, holding their locks.
     *
     * @return the constants, or {@code null} if not evaluated: a caller or a call on the way passes
     *         more than constants, a method can't be interpreted, or there are too many combinations
     */
    private Callers.Evaluated evaluate(Callers.Site top, long params, List<Callers.Link> below, String artifact, String method,
            int index, int arg) {
        synchronized (evaluations) {
            // the constants the caller passes, enum constants named by their fields
            final String topArtifact = pathOf(top);
            if (topArtifact == null || top.index() < 0) {
                return null;
            }
            final Analyzer.MethodResult caller = interpret(topArtifact, List.of(top.callerMethod())).get(top.callerMethod());
            final Analyzer topAnalyzer = analyzerOf(topArtifact);
            final CallSite topCall = caller == null ? null
                    : caller.calls().stream().filter(c -> c.index == top.index()).findFirst().orElse(null);
            if (topAnalyzer == null || topCall == null) {
                return null;
            }
            List<Object[]> bounds;
            synchronized (topAnalyzer) {
                bounds = topAnalyzer.combinations(topCall.args, params);
            }
            if (bounds == null) {
                return null;
            }
            return evaluate(bounds, below, artifact, method, index, arg);
        }
    }

    private Callers.Evaluated evaluate(List<Object[]> bounds, List<Callers.Link> below, String artifact, String method,
            int index, int arg) {
        for (int k = 0;; k++) {
            final boolean last = k == below.size();
            final String in = last ? method : below.get(k).via().callerMethod();
            final String inArtifact = last ? artifact : pathOf(below.get(k).via());
            final int at = last ? index : below.get(k).via().index();
            if (inArtifact == null || at < 0) {
                return null;
            }
            interpret(inArtifact, List.of(in));
            final Analyzer analyzer = analyzerOf(inArtifact);
            if (analyzer == null) {
                return null;
            }
            final Set<List<Object>> next = new LinkedHashSet<>();
            final Set<Object> consts = new LinkedHashSet<>();
            boolean open = false;
            boolean reached = false;
            for (Object[] bound : bounds) {
                final List<CallSite> calls;
                synchronized (analyzer) {
                    calls = analyzer.specializedCalls(in, bound, last ? null : below.get(k).storedIn());
                }
                if (calls == null) {
                    return null;
                }
                final CallSite cs = calls.stream().filter(c -> c.index == at).findFirst().orElse(null);
                if (cs == null) {
                    // not reached with these constants
                    continue;
                }
                if (last) {
                    final AVal v = cs.args[arg];
                    reached = true;
                    consts.addAll(v.consts());
                    open |= v.completeness() != AVal.Completeness.EXACT || v.params() != 0 || !v.stored().isEmpty();
                } else {
                    final List<Object[]> c;
                    synchronized (analyzer) {
                        c = analyzer.combinations(cs.args, below.get(k).params());
                    }
                    if (c == null) {
                        return null;
                    }
                    c.forEach(b -> next.add(Arrays.asList(b)));
                    if (next.size() > Analyzer.MAX_COMBINATIONS) {
                        return null;
                    }
                }
            }
            if (last) {
                // not evaluated to constants: what the analysis found stands
                return reached && consts.isEmpty() && open ? null : new Callers.Evaluated(consts, open);
            }
            bounds = next.stream().map(List::toArray).toList();
        }
    }

    /** The path of a site's artifact, or {@code null} if it isn't analyzed. */
    private String pathOf(Callers.Site site) {
        final Program.Artifact a = site.artifact() == null ? null : program.artifact(site.artifact().path());
        return a == null ? null : a.path();
    }

    @Override
    public List<Callers.Hit> resolveOnReceiver(String method, AVal.StoredParam stored) {
        return Callers.resolveOnReceiver(hierarchy, this::callsTo, this, method, stored);
    }

    /**
     * Returns the calls that may run a method: those to it and, through a supertype, to the same
     * method declared there, interfaces included, in any analyzed artifact, each with its caller's
     * interpretation in that artifact.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @return the calls, by the method they invoke as {@link Callers#dispatchSources} orders them,
     *         then in {@link Callers.Call#ORDER}
     */
    @Override
    public List<Callers.Call> callsReaching(String method) {
        return Callers.reaching(hierarchy, this::callsTo, method);
    }

    /**
     * The class table as an artifact sees it.
     *
     * @param artifact the artifact's path
     * @return its view
     */
    @Override
    public Hierarchy.View view(String artifact) {
        return program.artifact(artifact).view();
    }

    /** The calls reaching a method, by its declaring key, with their callers' analyses; computed once. */
    private List<Callers.Call> callsTo(String source) {
        final List<Callers.Call> known = calls.get(source);
        if (known != null) {
            return known;
        }
        final List<Callers.Call> found = new ArrayList<>();
        callerKeysByArtifact(source).forEach((artifact, callers) -> {
            final Program.Artifact src = program.artifact(artifact);
            final Map<String, Analyzer.MethodResult> results = interpret(artifact, callers);
            final Analyzer analyzer = analyzerOf(artifact);
            if (analyzer == null) {
                return;
            }
            final ObjectCalls objects = objectsFor(artifact, results);
            for (String key : callers) {
                final Analyzer.MethodResult m = results.get(key);
                if (m == null) {
                    continue;
                }
                for (CallSite cs : m.calls()) {
                    if (analyzedClasses.contains(cs.owner)
                            && hierarchy.declaring(cs.owner + "." + cs.name + cs.descriptor).equals(source)) {
                        found.add(new Callers.Call(analyzer, objects, m, cs, src == null ? null : src.coordinates(),
                                artifact.isEmpty() ? "" : artifact + "/"));
                    }
                }
            }
        });
        found.sort(Callers.Call.ORDER);
        final List<Callers.Call> raced = calls.putIfAbsent(source, List.copyOf(found));
        return raced == null ? List.copyOf(found) : raced;
    }

    /** The methods calling every copy of a method, by the artifacts containing their class, in the class table's order. */
    private Map<String, List<String>> callerKeysByArtifact(String source) {
        final Set<String> callerKeys = new TreeSet<>();
        for (int id : graph.methods(source)) {
            for (int caller : graph.callers(id)) {
                callerKeys.add(graph.methodKey(caller));
            }
        }
        final Map<String, List<String>> byArtifact = new TreeMap<>(hierarchy::compare);
        for (String key : callerKeys) {
            for (String artifact : hierarchy.artifacts(key.substring(0, key.indexOf('.')))) {
                byArtifact.computeIfAbsent(artifact, k -> new ArrayList<>()).add(key);
            }
        }
        return byArtifact;
    }

    /**
     * The number of methods interpreted so far, for logging.
     *
     * @return the methods, counted once per artifact interpreting them
     */
    public long methodsInterpreted() {
        return workers.interpretations();
    }

    /**
     * The number of times a value came down to a call another way than its {@link Callers.Route}
     * says, for logging: what happens to an object made with it there isn't followed.
     *
     * @return the other ways, over all questions
     */
    public long otherWays() {
        return otherWays.sum();
    }

    /**
     * The number of distinct artifacts interpreted in, for logging.
     *
     * @return the artifacts
     */
    public int artifactsInterpreted() {
        return interpreted.size();
    }

    /**
     * The time spent reading artifacts and interpreting methods so far, for logging.
     *
     * @return milliseconds, summed over threads
     */
    public long millis() {
        return nanos.get() / 1_000_000 + workers.millis();
    }

    /** The call sites reaching a method, by its declaring key; computed once. */
    private List<Callers.Site> sitesOf(String source) {
        final List<Callers.Site> known = sites.get(source);
        if (known != null) {
            return known;
        }
        final List<Callers.Site> found = findSites(source);
        final List<Callers.Site> raced = sites.putIfAbsent(source, found);
        return raced == null ? found : raced;
    }

    /** The call sites reaching a method, by its declaring key: those of the calls reaching it. */
    private List<Callers.Site> findSites(String source) {
        final List<Callers.Site> result = new ArrayList<>();
        for (Callers.Call c : callsTo(source)) {
            final Callers.Site site = Callers.site(c.caller(), c.call(), c.artifact(), c.prefix(), c.objects());
            if (site != null) {
                result.add(site);
            }
        }
        result.sort(Callers.SITE_ORDER);
        return List.copyOf(result);
    }

    /**
     * The interpretations of methods in an artifact, those not done yet asked as a question: its
     * answer comes once nothing they depend on, in any artifact, is left to interpret, so it's
     * final, and the same whatever was asked before.
     */
    private Map<String, Analyzer.MethodResult> interpret(String artifact, List<String> methods) {
        final Map<String, Analyzer.MethodResult> done = interpreted.computeIfAbsent(artifact, k -> new ConcurrentHashMap<>());
        final List<String> missing = methods.stream().filter(m -> !done.containsKey(m)).toList();
        if (missing.isEmpty()) {
            return done;
        }
        final Workers.Site site = site(artifact);
        if (site == null) {
            return done;
        }
        final int question = workers.open();
        try {
            final long[] bits = Workers.bit(question);
            workers.post(site, () -> site.analyzer.ask(missing, bits), workers.counted(bits));
            workers.await(question);
        } finally {
            workers.close(question);
        }
        synchronized (site.analyzer) {
            // a method the JAR doesn't have, e.g. of a copy the class table didn't keep, has no result
            for (String m : missing) {
                final Analyzer.MethodResult r = site.analyzer.result(m);
                done.putIfAbsent(m, r == null ? EMPTY : r);
            }
            // and the closure's, final too: what's kept doesn't depend on what other questions
            // interpreted in the meantime, e.g. the calls setting up objects (ObjectCalls)
            for (String m : site.analyzer.closure(missing)) {
                final Analyzer.MethodResult r = site.analyzer.result(m);
                if (r != null) {
                    done.putIfAbsent(m, r);
                }
            }
        }
        return done;
    }

    /** An artifact's site: its classes, read once, interpreted by {@link #workers}; {@code null} if it isn't analyzed. */
    private Workers.Site site(String artifact) {
        final Program.Artifact src = program.artifact(artifact);
        if (src == null) {
            return null;
        }
        return analyses.computeIfAbsent(artifact, k -> {
            final long t0 = System.nanoTime();
            final Analyzer a = new Analyzer();
            a.siteIds(siteIds.of(artifact));
            a.addJar(src.jar(), program.jars());
            a.recordOrderOf(orderOf.apply(src));
            a.externalReturns(new SiteReturns(artifact));
            a.workers(workers);
            a.onExported(method -> publish(artifact, a, method));
            a.onExportedField(field -> publishField(artifact, a, field));
            nanos.addAndGet(System.nanoTime() - t0);
            return new Workers.Site(a);
        });
    }

    /** Returns the analyzer of an already-loaded artifact site, or {@code null}. */
    private Analyzer analyzerOf(String artifact) {
        final Workers.Site s = analyses.get(artifact);
        return s == null ? null : s.analyzer;
    }

    /**
     * Returns a shared {@link ObjectCalls} over an artifact's interpreted methods, rebuilding it
     * only when additional methods have been interpreted since the last snapshot.
     *
     * @param artifact the artifact's path
     * @param results the artifact's interpreted methods so far
     * @return the shared {@link ObjectCalls}
     */
    private ObjectCalls objectsFor(String artifact, Map<String, Analyzer.MethodResult> results) {
        final int size = results.size();
        final CachedObjects cached = objectCalls.get(artifact);
        if (cached != null && cached.size() == size) {
            return cached.calls();
        }
        final List<Analyzer.MethodResult> snapshot = List.copyOf(results.values());
        final ObjectCalls built = new ObjectCalls(snapshot, this, program.artifact(artifact).coordinates(), artifact + "/");
        objectCalls.put(artifact, new CachedObjects(snapshot.size(), built));
        return built;
    }

    @Override
    public ObjectCalls callsAt(String artifact, int site) {
        final String in = siteIds.artifactOf(site);
        // asked for even if interpreted already, for what it returned: only what's asked for is kept
        return in.equals(artifact) ? null : objectsFor(in, interpret(in, List.of(siteIds.methodOf(site))));
    }

    @Override
    public List<AVal.Ref> rows(String artifact, AVal.PendingKey key) {
        return analyzer(artifact).rows(key);
    }

    @Override
    public ObjectCalls callsOf(String artifact, String method) {
        final Node n = methodNode(artifact, method);
        return n == null ? null : objectsFor(n.artifact(), interpret(n.artifact(), List.of(method)));
    }

    /** An {@link ObjectCalls} snapshot paired with the number of methods it was built over. */
    private record CachedObjects(int size, ObjectCalls calls) {
    }

    /**
     * The number of methods of other artifacts summarized for their callers, for logging.
     *
     * @return the methods
     */
    public long methodsSummarized() {
        return summarized.get();
    }

    /**
     * The number of methods stopped at the interpretation cap, for logging.
     *
     * @return artifact path -> its capped methods, for the artifacts with any
     */
    public Map<String, Integer> cappedMethods() {
        final Map<String, Integer> result = new TreeMap<>();
        analyses.forEach((artifact, site) -> {
            synchronized (site.analyzer) {
                if (site.analyzer.cappedMethods() > 0) {
                    result.put(artifact, site.analyzer.cappedMethods());
                }
            }
        });
        return result;
    }

    /** A method of an artifact, {@code owner.name+descriptor} as referenced. */
    private record Node(String artifact, String method) {
    }

    /** A published value of a method or static field of an artifact, as read from other artifacts. */
    private static final class Published<T> {
        /** Whether it's made, and what it is: {@code null} if nothing is known. */
        private volatile boolean made;
        private volatile T value;
        /** The artifacts whose interpretations read it, to be told when it changes. */
        private final Set<String> subscribers = ConcurrentHashMap.newKeySet();
        /** The questions it's asked for, as bits. Guarded by itself. */
        private long[] requested = {};

        /** Returns the published value, or {@code pending} if not made yet. */
        T read(T pending) {
            return made ? value : pending;
        }
    }

    private Published<ExternalReturns.Summary> published(Node n) {
        return published.computeIfAbsent(n, k -> new Published<>());
    }

    /** The published state of a static field of an artifact. */
    private Published<AVal.Passed> publishedField(Node n) {
        return publishedFields.computeIfAbsent(n, k -> new Published<>());
    }

    /** The method of another analyzed artifact a call from an artifact runs exactly, or {@code null}. */
    private Node node(String from, String call) {
        final int dot = call.indexOf('.');
        final String owner = call.substring(0, dot);
        if (!analyzedClasses.contains(owner)) {
            return null;
        }
        final Hierarchy.View view = view(from);
        final String artifact = view.artifactOf(owner);
        if (artifact == null || artifact.equals(from) || program.artifact(artifact) == null) {
            return null;
        }
        final ClassInfo info = view.get(owner);
        return info != null && info.exact().contains(call.substring(dot + 1)) ? new Node(artifact, call) : null;
    }

    /**
     * Any declared method (exact or dispatchable) of another analyzed artifact, or {@code null}.
     *
     * @param from the calling artifact
     * @param call {@code owner.name+descriptor}
     * @return the target node in another artifact, or {@code null}
     */
    private Node methodNode(String from, String call) {
        final int dot = call.indexOf('.');
        if (dot < 0) {
            return null;
        }
        final String owner = call.substring(0, dot);
        if (!analyzedClasses.contains(owner)) {
            return null;
        }
        final Hierarchy.View view = view(from);
        final String artifact = view.artifactOf(owner);
        if (artifact == null || artifact.equals(from) || program.artifact(artifact) == null) {
            return null;
        }
        final ClassInfo info = view.get(owner);
        return info != null && info.methods().contains(call.substring(dot + 1)) ? new Node(artifact, call) : null;
    }

    /**
     * Resolves a virtual or interface call on a concrete receiver class to the implementing method
     * in another analyzed artifact, or {@code null}.
     *
     * @param from the calling artifact
     * @param receiverType internal name of the receiver's concrete class
     * @param member {@code name+descriptor}
     * @return the implementing method {@code owner.name+descriptor} in another artifact, or {@code null}
     */
    private String resolveDispatch(String from, String receiverType, String member) {
        final Hierarchy.View view = view(from);
        String type = receiverType;
        final Set<String> seen = new HashSet<>();
        while (type != null && seen.add(type)) {
            if (!analyzedClasses.contains(type)) {
                return null;
            }
            final ClassInfo info = view.get(type);
            if (info == null) {
                return null;
            }
            if (info.methods().contains(member)) {
                final String artifact = view.artifactOf(type);
                return artifact != null && !artifact.equals(from) && program.artifact(artifact) != null
                        ? type + "." + member
                        : null;
            }
            type = info.superclass();
        }
        return null;
    }

    /** The static field of another analyzed artifact as seen from {@code from}, or {@code null}. */
    private Node fieldNode(String from, String field) {
        final int dot = field.indexOf('.');
        if (dot < 0) {
            return null;
        }
        final String owner = field.substring(0, dot);
        if (!analyzedClasses.contains(owner)) {
            return null;
        }
        final String artifact = view(from).artifactOf(owner);
        if (artifact == null || artifact.equals(from) || program.artifact(artifact) == null) {
            return null;
        }
        return new Node(artifact, field);
    }

    /**
     * Records newly requesting question bits on a published place.
     *
     * @param p the published place
     * @param questions the asking question bits, or {@code null}
     * @return the bits not previously requested on {@code p}, or {@code null} if none
     */
    private static long[] freshBits(Published<?> p, long[] questions) {
        if (questions == null) {
            return null;
        }
        synchronized (p) {
            final long[] r = p.requested;
            long[] more = null;
            for (int i = 0; i < questions.length; i++) {
                final long w = questions[i] & ~(i < r.length ? r[i] : 0);
                if (w != 0) {
                    if (more == null) {
                        more = new long[questions.length];
                    }
                    more[i] = w;
                }
            }
            if (more == null) {
                return null;
            }
            final long[] merged = Arrays.copyOf(r, Math.max(r.length, more.length));
            for (int i = 0; i < more.length; i++) {
                merged[i] |= more[i];
            }
            p.requested = merged;
            return more;
        }
    }

    /**
     * Asks for a method's summary for questions it isn't asked for yet: its artifact interprets it,
     * with what it depends on, for them, and publishes its summary each time it's interpreted.
     *
     * @param from the site reading it
     */
    private void request(Node n, Published<ExternalReturns.Summary> p, long[] questions, String from) {
        final long[] more = freshBits(p, questions);
        if (more == null) {
            return;
        }
        // asked for questions answered already, no one waits for it: a question depending on its
        // reader later asks for it again through what the reader read
        final long[] counted = workers.counted(more);
        if (counted == null) {
            return;
        }
        final Workers.Site site = site(n.artifact());
        workers.post(site, () -> {
            final Analyzer a = site.analyzer;
            if (!a.ask(List.of(n.method()), more).isEmpty()) {
                // nothing to interpret: what it returns isn't known
                publish(n, null, null);
            } else if (a.export(n.method())) {
                publish(n.artifact(), a, n.method());
            }
            // a change published before these questions depended on the method isn't counted for
            // them: a message after it, counted for them, holds them until the reader has it
            if (p.made) {
                workers.post(analyses.get(from), () -> {
                }, workers.counted(more));
            }
        }, counted);
    }

    /**
     * Asks for a static field's value for questions it isn't asked for yet: its artifact
     * interprets its writers and publishes its value as it settles or grows.
     *
     * @param n the field's artifact and {@code owner.name}
     * @param p the field's published state
     * @param questions the asking question bits, or {@code null}
     * @param from the site reading it
     */
    private void requestField(Node n, Published<AVal.Passed> p, long[] questions, String from) {
        final long[] more = freshBits(p, questions);
        if (more == null) {
            return;
        }
        final long[] counted = workers.counted(more);
        if (counted == null) {
            return;
        }
        final Workers.Site site = site(n.artifact());
        workers.post(site, () -> {
            final Analyzer a = site.analyzer;
            if (a.askField(n.method(), more)) {
                publishField(n, null, null);
            } else if (a.exportField(n.method())) {
                publishField(n.artifact(), a, n.method());
            }
            if (p.made) {
                workers.post(analyses.get(from), () -> {
                }, workers.counted(more));
            }
        }, counted);
    }

    /** Publishes a static field's value as its artifact left it, holding the analyzer's monitor. */
    private void publishField(String artifact, Analyzer a, String field) {
        publishField(new Node(artifact, field), a.fieldSummary(field), a.questionsOfField(field));
    }

    /**
     * Publishes a static field's value if it changed, notifying the artifacts reading it for the
     * questions depending on its writers.
     */
    private void publishField(Node n, AVal.Passed value, long[] questions) {
        final Published<AVal.Passed> p = publishedField(n);
        if (p.made && Objects.equals(p.value, value)) {
            return;
        }
        p.value = value;
        p.made = true;
        final List<String> field = List.of(n.method());
        for (String reader : p.subscribers) {
            final Workers.Site site = analyses.get(reader);
            workers.post(site, () -> site.analyzer.externalFieldsChanged(field), workers.counted(questions));
        }
    }

    /** Publishes a method's summary as its artifact's interpretation left it, holding the analyzer's monitor. */
    private void publish(String artifact, Analyzer a, String method) {
        publish(new Node(artifact, method), a.exportedSummary(method), a.questionsOf(method));
    }

    /**
     * Publishes a summary if it changed, telling the artifacts reading it, for the questions
     * depending on the method, before the interpretation or message publishing it stops counting.
     */
    private void publish(Node n, ExternalReturns.Summary summary, long[] questions) {
        final Published<ExternalReturns.Summary> p = published(n);
        if (p.made && Objects.equals(p.value, summary)) {
            return;
        }
        p.value = summary;
        if (!p.made) {
            p.made = true;
            if (summary != null) {
                summarized.incrementAndGet();
            }
        }
        final List<String> call = List.of(n.method());
        for (String reader : p.subscribers) {
            final Workers.Site site = analyses.get(reader);
            workers.post(site, () -> site.analyzer.externalChanged(call), workers.counted(questions));
        }
    }

    /**
     * What methods of other artifacts return, as an artifact reads them: it's told of a summary's
     * changes by a message to its site.
     */
    private final class SiteReturns implements ExternalReturns {
        private final String artifact;

        SiteReturns(String artifact) {
            this.artifact = artifact;
        }

        @Override
        public String dispatchTarget(String receiverType, String member) {
            return resolveDispatch(artifact, receiverType, member);
        }

        @Override
        public AVal.Passed evaluated(String call, Object[] bound) {
            final Node n = methodNode(artifact, call);
            final Published<ExternalReturns.Summary> p = n == null ? null : published.get(n);
            // no question for it: a call evaluated is one the method's own interpretation read, which
            // asked for it with the question its evaluation waited for, so its artifact's analysis of
            // it is final; the specialized results the analyzer keeps aren't invalidated after
            if (p == null || !p.made || p.value == null) {
                return null;
            }
            final Analyzer analyzer = analyzerOf(n.artifact());
            if (analyzer == null) {
                return null;
            }
            synchronized (analyzer) {
                return analyzer.specializedReturn(n.method(), bound);
            }
        }

        @Override
        public boolean inOtherArtifact(String internalName) {
            if (!analyzedClasses.contains(internalName)) {
                return false;
            }
            final String owner = view(artifact).artifactOf(internalName);
            return owner != null && !owner.equals(artifact);
        }

        @Override
        public ExternalReturns.Summary returned(String call, long[] questions) {
            final Node n = node(artifact, call);
            return n == null ? null : readMethod(n, questions);
        }

        @Override
        public ExternalReturns.Summary dispatched(String target, long[] questions) {
            final Node n = methodNode(artifact, target);
            return n == null ? null : readMethod(n, questions);
        }

        /** Subscribes this site to {@code n}, requests it for {@code questions}, and returns its current value. */
        private ExternalReturns.Summary readMethod(Node n, long[] questions) {
            final Published<ExternalReturns.Summary> p = published(n);
            // before reading it: told of a change made after the read
            p.subscribers.add(artifact);
            DemandCallIndex.this.request(n, p, questions, artifact);
            return p.read(PENDING_SUMMARY);
        }

        @Override
        public void request(String call, long[] questions) {
            final Node n = methodNode(artifact, call);
            if (n != null) {
                DemandCallIndex.this.request(n, published(n), questions, artifact);
            }
        }

        @Override
        public AVal.Passed field(String field, long[] questions) {
            final Node n = fieldNode(artifact, field);
            if (n == null) {
                return null;
            }
            final Published<AVal.Passed> p = publishedField(n);
            p.subscribers.add(artifact);
            DemandCallIndex.this.requestField(n, p, questions, artifact);
            return p.read(PENDING);
        }

        @Override
        public void requestField(String field, long[] questions) {
            final Node n = fieldNode(artifact, field);
            if (n != null) {
                DemandCallIndex.this.requestField(n, publishedField(n), questions, artifact);
            }
        }
    }

    private static final Analyzer.MethodResult EMPTY = new Analyzer.MethodResult("", "", "", List.of(), AVal.UNKNOWN);
}
