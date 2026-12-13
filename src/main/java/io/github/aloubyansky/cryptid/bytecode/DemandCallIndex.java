package io.github.aloubyansky.cryptid.bytecode;

import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;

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

    /**
     * An analyzed artifact.
     *
     * @param coordinates its coordinates
     * @param jar its JAR
     */
    public record Source(ArtifactCoordinates coordinates, Path jar) {
    }

    private final Set<String> analyzedClasses;
    private final Hierarchy hierarchy;
    private final CallGraph graph;
    private final Map<String, Source> artifacts;
    private final JarCache jarCache;
    private final Function<String, Hierarchy.View> views;

    /** declaring method key -> the call sites reaching it, in {@link Callers#SITE_ORDER} */
    private final Map<String, List<Callers.Site>> sites = new ConcurrentHashMap<>();
    /** method, by its declaring key -> the calls reaching it, with their callers' analyses */
    private final Map<String, List<Callers.Call>> calls = new ConcurrentHashMap<>();
    /** artifact path -> method key -> its interpretation there */
    private final Map<String, Map<String, Analyzer.MethodResult>> interpreted = new ConcurrentHashMap<>();
    /** artifact path -> its classes, read once and kept for further closures */
    private final Map<String, Analyzer> analyzers = new ConcurrentHashMap<>();
    /** method of an artifact -> what it returns, empty if not known; made once, fixed */
    private final Map<Node, Optional<AVal.Passed>> summaries = new ConcurrentHashMap<>();
    /** method of an artifact -> the methods of other artifacts its summary depends on */
    private final Map<Node, List<Node>> dependencies = new ConcurrentHashMap<>();
    /** artifact path -> its view of the classes */
    private final Map<String, Hierarchy.View> viewsByArtifact = new ConcurrentHashMap<>();
    private final AtomicLong summarized = new AtomicLong();
    /** Held by one evaluation of selected constants at a time, see {@link #evaluate}. */
    private final Object evaluations = new Object();
    private final AtomicLong inCycles = new AtomicLong();
    private final AtomicLong methodsInterpreted = new AtomicLong();
    private final AtomicLong artifactsRead = new AtomicLong();
    private final AtomicLong nanos = new AtomicLong();

    /**
     * Creates an index over a finished call graph.
     *
     * @param analyzedClasses internal names of all classes of all artifacts
     * @param hierarchy the class table, complete
     * @param graph the call graph, finished
     * @param artifacts the analyzed artifacts by path, e.g. {@code g/a/v}, as the class table
     *        and the call graph name them
     * @param jarCache the JAR cache
     */
    public DemandCallIndex(Set<String> analyzedClasses, Hierarchy hierarchy, CallGraph graph, Map<String, Source> artifacts,
            JarCache jarCache) {
        this(analyzedClasses, hierarchy, graph, artifacts, jarCache, artifact -> hierarchy.view(List.of(artifact)));
    }

    /**
     * Creates an index over a finished call graph, with how each artifact sees the class table.
     *
     * @param analyzedClasses internal names of all classes of all artifacts
     * @param hierarchy the class table, complete
     * @param graph the call graph, finished
     * @param artifacts the analyzed artifacts by path
     * @param jarCache the JAR cache
     * @param views how each artifact, by path, sees the classes: which copy of a class in several
     *        artifacts it gets, as for the call graph
     */
    public DemandCallIndex(Set<String> analyzedClasses, Hierarchy hierarchy, CallGraph graph, Map<String, Source> artifacts,
            JarCache jarCache, Function<String, Hierarchy.View> views) {
        this.views = views;
        this.analyzedClasses = analyzedClasses;
        this.hierarchy = hierarchy;
        this.graph = graph;
        this.artifacts = Map.copyOf(artifacts);
        this.jarCache = jarCache;
    }

    @Override
    public List<Callers.Hit> resolve(String method, long params, Flow.Gaps gaps) {
        return Callers.resolve(hierarchy, this::sitesOf, method, params, gaps);
    }

    @Override
    public Callers.Selected select(String method, long selectors, Set<Object> consts, boolean open, CallSite call, int arg,
            String artifact) {
        if (call.index < 0) {
            return Callers.select(hierarchy, this::sitesOf, method, selectors, consts, open);
        }
        return Callers.select(hierarchy, this::sitesOf, method, selectors, consts, open,
                (top, params, below) -> evaluate(top, params, below, artifact, method, call.index, arg));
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
            final Analyzer topAnalyzer = analyzers.get(topArtifact);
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
            final Analyzer analyzer = analyzers.get(inArtifact);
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
        if (site.artifact() == null) {
            return null;
        }
        for (Map.Entry<String, Source> e : artifacts.entrySet()) {
            if (site.artifact().equals(e.getValue().coordinates())) {
                return e.getKey();
            }
        }
        return null;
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
        return views.apply(artifact);
    }

    /** The calls reaching a method, by its declaring key, with their callers' analyses; computed once. */
    private List<Callers.Call> callsTo(String source) {
        final List<Callers.Call> known = calls.get(source);
        if (known != null) {
            return known;
        }
        final List<Callers.Call> found = new ArrayList<>();
        callerKeysByArtifact(source).forEach((artifact, callers) -> {
            final Source src = artifacts.get(artifact);
            final Map<String, Analyzer.MethodResult> results = interpret(artifact, callers);
            final Analyzer analyzer = analyzers.get(artifact);
            if (analyzer == null) {
                return;
            }
            final ObjectCalls objects;
            synchronized (results) {
                objects = new ObjectCalls(List.copyOf(results.values()));
            }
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
        return methodsInterpreted.get();
    }

    /**
     * The number of times an artifact was read to interpret methods, for logging.
     *
     * @return the reads
     */
    public long artifactsRead() {
        return artifactsRead.get();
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
        return nanos.get() / 1_000_000;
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

    /** The interpretations of methods in an artifact, interpreting those not done yet as a closure. */
    private Map<String, Analyzer.MethodResult> interpret(String artifact, List<String> methods) {
        final Map<String, Analyzer.MethodResult> done = interpreted.computeIfAbsent(artifact, k -> new ConcurrentHashMap<>());
        final List<String> missing = methods.stream().filter(m -> !done.containsKey(m)).toList();
        if (missing.isEmpty()) {
            return done;
        }
        final Analyzer analyzer = analyzer(artifact);
        if (analyzer == null) {
            return done;
        }
        // what methods of other artifacts called return, made before taking the locks, since
        // making it may interpret in other artifacts
        final Set<String> external;
        synchronized (analyzer) {
            external = analyzer.externalCalls(analyzer.closure(missing));
        }
        prepare(artifact, external);
        synchronized (done) {
            final List<String> still = missing.stream().filter(m -> !done.containsKey(m)).toList();
            if (still.isEmpty()) {
                return done;
            }
            final long t0 = System.nanoTime();
            // a later closure in the same analyzer gets the same values: those of an earlier one
            // are already the whole artifact's, so they don't change
            final Map<String, Analyzer.MethodResult> results = new HashMap<>();
            // under the analyzer's lock too, which questions about receivers take to read its heap
            final long before;
            final long after;
            synchronized (analyzer) {
                before = analyzer.interpretations;
                for (Analyzer.MethodResult m : analyzer.analyze(analyzer.closure(still))) {
                    results.put(m.method(), m);
                }
                after = analyzer.interpretations;
            }
            methodsInterpreted.addAndGet(after - before);
            // a method the JAR doesn't have, e.g. of a copy the class table didn't keep, has no result
            for (String m : still) {
                done.put(m, results.getOrDefault(m, EMPTY));
            }
            results.forEach(done::putIfAbsent);
            nanos.addAndGet(System.nanoTime() - t0);
        }
        return done;
    }

    /** An artifact's classes, read once, with the summaries of other artifacts' methods; {@code null} if it isn't analyzed. */
    private Analyzer analyzer(String artifact) {
        final Source src = artifacts.get(artifact);
        if (src == null) {
            return null;
        }
        return analyzers.computeIfAbsent(artifact, k -> {
            final long t0 = System.nanoTime();
            final Analyzer a = new Analyzer();
            a.addJar(src.jar(), jarCache);
            a.externalReturns(returns(artifact));
            artifactsRead.incrementAndGet();
            nanos.addAndGet(System.nanoTime() - t0);
            return a;
        });
    }

    /**
     * What methods of other analyzed artifacts return, for interpreting an artifact: a method a
     * call runs exactly, as the artifact sees the classes, summarized by interpreting it in its
     * own artifact, with what the methods of other artifacts it calls return, and so on. Methods
     * whose summaries depend on each other across artifacts, a cycle of such calls, have none,
     * whichever is asked about first, so that answers don't depend on the order of questions.
     *
     * @param artifact the artifact interpreted, by path
     * @return the summaries
     */
    @Override
    public ExternalReturns returns(String artifact) {
        return new ExternalReturns() {
            @Override
            public void prepare(Collection<String> calls) {
                DemandCallIndex.this.prepare(artifact, calls);
            }

            @Override
            public AVal.Passed evaluated(String call, Object[] bound) {
                final Node n = node(artifact, call);
                final Optional<AVal.Passed> s = n == null ? null : summaries.get(n);
                if (s == null || s.isEmpty()) {
                    return null;
                }
                interpret(n.artifact(), List.of(n.method()));
                final Analyzer analyzer = analyzers.get(n.artifact());
                if (analyzer == null) {
                    return null;
                }
                synchronized (analyzer) {
                    return analyzer.specializedReturn(n.method(), bound);
                }
            }

            @Override
            public AVal.Passed returned(String call) {
                final Node n = node(artifact, call);
                final Optional<AVal.Passed> s = n == null ? null : summaries.get(n);
                return s == null ? null : s.orElse(null);
            }

            @Override
            public boolean inOtherArtifact(String internalName) {
                if (!analyzedClasses.contains(internalName)) {
                    return false;
                }
                final String owner = viewsByArtifact.computeIfAbsent(artifact, views).artifactOf(internalName);
                return owner != null && !owner.equals(artifact);
            }
        };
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
     * The number of methods without a summary for being in a cycle of calls across artifacts, for
     * logging.
     *
     * @return the methods
     */
    public long methodsInCycles() {
        return inCycles.get();
    }

    /** A method of an artifact, {@code owner.name+descriptor} as referenced. */
    private record Node(String artifact, String method) {
    }

    /** The method of another analyzed artifact a call from an artifact runs exactly, or {@code null}. */
    private Node node(String from, String call) {
        final int dot = call.indexOf('.');
        final String owner = call.substring(0, dot);
        if (!analyzedClasses.contains(owner)) {
            return null;
        }
        final Hierarchy.View view = viewsByArtifact.computeIfAbsent(from, views);
        final String artifact = view.artifactOf(owner);
        if (artifact == null || artifact.equals(from) || !artifacts.containsKey(artifact)) {
            return null;
        }
        final ClassInfo info = view.get(owner);
        return info != null && info.exact().contains(call.substring(dot + 1)) ? new Node(artifact, call) : null;
    }

    /** Makes the summaries of the methods of other artifacts that calls from an artifact run exactly. */
    private void prepare(String from, Collection<String> calls) {
        Cycles cycles = null;
        for (String call : calls) {
            final Node n = node(from, call);
            if (n != null && !summaries.containsKey(n)) {
                if (cycles == null) {
                    cycles = new Cycles();
                }
                cycles.visit(n);
            }
        }
    }

    /** The methods of other artifacts a method's summary depends on: those its closure calls exactly. */
    private List<Node> dependencies(Node n) {
        final List<Node> known = dependencies.get(n);
        if (known != null) {
            return known;
        }
        final Analyzer analyzer = analyzer(n.artifact());
        final List<Node> found = new ArrayList<>();
        if (analyzer != null) {
            final Set<String> calls;
            synchronized (analyzer) {
                calls = analyzer.externalCalls(analyzer.closure(List.of(n.method())));
            }
            for (String call : new TreeSet<>(calls)) {
                final Node d = node(n.artifact(), call);
                if (d != null) {
                    found.add(d);
                }
            }
        }
        final List<Node> raced = dependencies.putIfAbsent(n, List.copyOf(found));
        return raced == null ? List.copyOf(found) : raced;
    }

    /**
     * Summarizes methods after those they depend on, finding the cycles among them as strongly
     * connected components (Tarjan), over all methods reached, summarized or not, so that whether a
     * method is in a cycle doesn't depend on what another thread summarized first.
     */
    private final class Cycles {
        private final Map<Node, Integer> index = new HashMap<>();
        private final Map<Node, Integer> low = new HashMap<>();
        private final Deque<Node> stack = new ArrayDeque<>();
        private final Set<Node> onStack = new HashSet<>();

        void visit(Node v) {
            if (index.containsKey(v)) {
                return;
            }
            final int i = index.size();
            index.put(v, i);
            low.put(v, i);
            stack.push(v);
            onStack.add(v);
            boolean selfLoop = false;
            for (Node w : dependencies(v)) {
                selfLoop |= w.equals(v);
                if (!index.containsKey(w)) {
                    visit(w);
                    low.put(v, Math.min(low.get(v), low.get(w)));
                } else if (onStack.contains(w)) {
                    low.put(v, Math.min(low.get(v), index.get(w)));
                }
            }
            if (low.get(v) == i) {
                final List<Node> component = new ArrayList<>();
                Node w;
                do {
                    w = stack.pop();
                    onStack.remove(w);
                    component.add(w);
                } while (!w.equals(v));
                if (component.size() > 1 || selfLoop) {
                    for (Node c : component) {
                        if (summaries.putIfAbsent(c, Optional.empty()) == null) {
                            inCycles.incrementAndGet();
                        }
                    }
                } else if (!summaries.containsKey(v)) {
                    final AVal.Passed s = summarize(v);
                    if (summaries.putIfAbsent(v, Optional.ofNullable(s)) == null) {
                        summarized.incrementAndGet();
                    }
                }
            }
        }
    }

    /** Interprets a method in its artifact, the summaries it depends on made, for what it returns. */
    private AVal.Passed summarize(Node n) {
        interpret(n.artifact(), List.of(n.method()));
        final Analyzer analyzer = analyzers.get(n.artifact());
        if (analyzer == null) {
            return null;
        }
        synchronized (analyzer) {
            return analyzer.returnSummary(n.method());
        }
    }

    private static final Analyzer.MethodResult EMPTY = new Analyzer.MethodResult("", "", "", List.of(), AVal.UNKNOWN);
}
