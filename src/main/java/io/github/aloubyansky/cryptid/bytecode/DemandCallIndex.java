package io.github.aloubyansky.cryptid.bytecode;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;

/**
 * Resolves the values of a method's parameters from its callers, finding the callers in the call
 * graph and interpreting them on demand: in each artifact containing a caller's class, the
 * closure of the callers asked about there ({@link Analyzer#closure}), which gives them the values
 * interpreting the whole artifact would. The call sites found are those interpreting every method
 * of every artifact gives, which the tests check against an index of them; but only the callers
 * asked about are interpreted.
 *
 * <p>Thread-safe. Interpretations, and the classes of the artifacts interpreted in, are kept for
 * the life of the index.
 */
public final class DemandCallIndex implements CallResolver {

    /**
     * An analyzed artifact.
     *
     * @param coordinates its coordinates
     * @param jar its JAR
     */
    public record Source(ArtifactCoordinates coordinates, Path jar) {}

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
     *     and the call graph name them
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
     *     artifacts it gets, as for the call graph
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
    public List<Callers.Hit> resolve(String method, long params) {
        return Callers.resolve(hierarchy, this::sitesOf, method, params);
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
     *     then in {@link Callers.Call#ORDER}
     */
    @Override
    public List<Callers.Call> callsReaching(String method) {
        final List<String> sources = Callers.dispatchSources(hierarchy, method);
        if (sources.size() == 1) {
            return callsTo(sources.get(0));
        }
        final List<Callers.Call> result = new ArrayList<>();
        for (String source : sources) {
            result.addAll(callsTo(source));
        }
        return result;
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

    private List<Callers.Site> findSites(String source) {
        // the callers of every copy of the method, interpreted in every artifact containing their
        // class, in the class table's order
        final Set<String> callerKeys = new TreeSet<>();
        for (int id : graph.methods(source)) {
            for (int caller : graph.callers(id)) {
                callerKeys.add(graph.methodKey(caller));
            }
        }
        if (callerKeys.isEmpty()) {
            return List.of();
        }
        final Map<String, List<String>> byArtifact = new TreeMap<>(hierarchy::compare);
        for (String key : callerKeys) {
            for (String artifact : hierarchy.artifacts(key.substring(0, key.indexOf('.')))) {
                byArtifact.computeIfAbsent(artifact, k -> new ArrayList<>()).add(key);
            }
        }
        final List<Callers.Site> result = new ArrayList<>();
        byArtifact.forEach((artifact, callers) -> {
            final Source src = artifacts.get(artifact);
            final Map<String, Analyzer.MethodResult> results = interpret(artifact, callers);
            // the calls on objects among what the artifact's analyzer interpreted, whose ids are its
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
                    if (!analyzedClasses.contains(cs.owner)
                            || !hierarchy.declaring(cs.owner + "." + cs.name + cs.descriptor).equals(source)) {
                        continue;
                    }
                    final Callers.Site site = Callers.site(m, cs, src == null ? null : src.coordinates(),
                            artifact.isEmpty() ? "" : artifact + "/", objects);
                    if (site != null) {
                        result.add(site);
                    }
                }
            }
        });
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
        final Source src = artifacts.get(artifact);
        if (src == null) {
            return done;
        }
        synchronized (done) {
            final List<String> still = missing.stream().filter(m -> !done.containsKey(m)).toList();
            if (still.isEmpty()) {
                return done;
            }
            final long t0 = System.nanoTime();
            // a later closure in the same analyzer gets the same values: those of an earlier one
            // are already the whole artifact's, so they don't change
            final Analyzer analyzer = analyzers.computeIfAbsent(artifact, k -> {
                final Analyzer a = new Analyzer();
                a.addJar(src.jar(), jarCache);
                artifactsRead.incrementAndGet();
                return a;
            });
            final Map<String, Analyzer.MethodResult> results = new HashMap<>();
            // under the analyzer's lock too, which questions about receivers take to read its heap
            synchronized (analyzer) {
                for (Analyzer.MethodResult m : analyzer.analyze(analyzer.closure(still))) {
                    results.put(m.method(), m);
                }
            }
            methodsInterpreted.addAndGet(results.size());
            // a method the JAR doesn't have, e.g. of a copy the class table didn't keep, has no result
            for (String m : still) {
                done.put(m, results.getOrDefault(m, EMPTY));
            }
            results.forEach(done::putIfAbsent);
            nanos.addAndGet(System.nanoTime() - t0);
        }
        return done;
    }

    private static final Analyzer.MethodResult EMPTY = new Analyzer.MethodResult("", "", "", List.of(), AVal.UNKNOWN);
}
