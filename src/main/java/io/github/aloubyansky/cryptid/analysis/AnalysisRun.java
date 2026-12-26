package io.github.aloubyansky.cryptid.analysis;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;

import org.jboss.logging.Logger;

import io.github.aloubyansky.cryptid.AnalysisInput;
import io.github.aloubyansky.cryptid.AnalysisOptions;
import io.github.aloubyansky.cryptid.ArtifactAnalysis;
import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.AssetOccurrence;
import io.github.aloubyansky.cryptid.CodeLocation;
import io.github.aloubyansky.cryptid.CryptoInventory;
import io.github.aloubyansky.cryptid.EntryPoint;
import io.github.aloubyansky.cryptid.InputArtifact;
import io.github.aloubyansky.cryptid.MethodId;
import io.github.aloubyansky.cryptid.NoEntryPointsException;
import io.github.aloubyansky.cryptid.bytecode.Availability;
import io.github.aloubyansky.cryptid.bytecode.DemandCallIndex;
import io.github.aloubyansky.cryptid.bytecode.JdkProviders;
import io.github.aloubyansky.cryptid.bytecode.ProviderRegistrations;
import io.github.aloubyansky.cryptid.detection.JcaUse;
import io.github.aloubyansky.cryptid.program.CallGraph;
import io.github.aloubyansky.cryptid.program.Hierarchy;
import io.github.aloubyansky.cryptid.program.JarCache;
import io.github.aloubyansky.cryptid.program.Program;
import io.github.aloubyansky.cryptid.reach.EntryPointDetector;
import io.github.aloubyansky.cryptid.reach.ReachabilityWalk;
import io.github.aloubyansky.cryptid.scan.ArtifactScan;
import io.github.aloubyansky.cryptid.scan.BytecodeScanner;
import io.github.aloubyansky.cryptid.scan.ProviderInstall;
import io.github.aloubyansky.cryptid.scan.ProviderResolution;
import io.github.aloubyansky.cryptid.scan.RegistryTables;
import io.github.aloubyansky.cryptid.scan.ServiceNames;
import io.github.aloubyansky.cryptid.spec.EntryPointSpecs;
import io.github.aloubyansky.cryptid.spec.RegistryNames;
import io.github.aloubyansky.cryptid.spec.Specs;
import io.github.aloubyansky.cryptid.util.Parallel;

/**
 * One analysis of a set of artifacts. Their {@link Program} is read without interpreting it, and
 * what of it can run is found. Then each JAR is prepared and detected in parallel, interpreting only
 * its candidate methods and what their values depend on, and the callers that questions about
 * values passed in are asked about. The scans are merged into the inventory in the order of the
 * artifacts. Scans kept in the cache directory are reused; the program is read also when every artifact's
 * scan is there, since what is reached and what can't run depend on all artifacts and aren't kept
 * with them.
 */
public final class AnalysisRun {

    private static final Logger log = Logger.getLogger(AnalysisRun.class);

    private final BytecodeScanner scanner;
    private final Path cacheDir;
    private final AnalysisOptions options;
    private final AnalysisInput input;
    private final EntryPointSpecs entryPointSpecs;
    /** The entry points and instantiated classes found, once searched for. */
    private EntryPointDetector.Result entryPoints;
    /** The number of application artifacts searched for entry points. */
    private int applicationArtifacts;
    /** The entry points of the walk, roots and callbacks, once it has run. */
    private List<EntryPoint> reachableEntryPoints;
    /** How each location is reached, once the walk has run. */
    private Function<CodeLocation, AssetOccurrence.Reach> reachability;
    /** What can't run because classes it needs are missing; known once the program is read. */
    private Availability availability;
    private final List<InputArtifact> artifacts;
    private final Parallel parallel;
    /** The cache of providers' registrations, or {@code null} without a cache directory. */
    private RegistrationsCache registrationsCache;
    /** The running JDK's providers' registrations, once read. */
    private List<ProviderRegistrations.Registrations> jdkRegistrations;
    /** The JDK whose providers resolution consulted, set when it did. */
    private String providerJdk;

    /**
     * Prepares an analysis.
     *
     * @param specs the specs, loaded once for all analyses
     * @param cacheDir the directory to keep scans in, or {@code null} for none
     * @param options the options
     * @param input the artifacts, with distinct coordinates, and what the caller knows of the
     *        application
     * @throws IllegalArgumentException if two artifacts have the same coordinates
     */
    public AnalysisRun(Specs specs, Path cacheDir, AnalysisOptions options, AnalysisInput input) {
        this.scanner = new BytecodeScanner(specs);
        this.entryPointSpecs = specs.entryPoints();
        this.cacheDir = cacheDir;
        this.options = options;
        this.input = input;
        this.artifacts = input.artifacts();
        final Set<ArtifactCoordinates> distinct = new HashSet<>();
        for (InputArtifact a : this.artifacts) {
            if (!distinct.add(a.coordinates())) {
                throw new IllegalArgumentException("Artifact given twice: " + a.coordinates());
            }
        }
        this.parallel = new Parallel(options.threads());
    }

    /**
     * Runs the analysis.
     *
     * @return the inventory, with an analysis for every artifact
     * @throws IOException if the cache directory can't be prepared
     */
    public CryptoInventory run() throws IOException {
        final Path resultsDir = cacheDir == null ? null : resultsDir();
        if (resultsDir != null) {
            log.infof("Results kept in %s", resultsDir);
        }
        final Map<ArtifactCoordinates, ArtifactScan> cached = new ConcurrentHashMap<>();
        if (resultsDir != null && !options.rescan()) {
            parallel.apply(artifacts, a -> {
                final Path file = resultFile(resultsDir, a.coordinates());
                if (Files.exists(file)) {
                    try {
                        cached.put(a.coordinates(), InventoryJson.read(file));
                    } catch (IOException e) {
                        log.warnf(e, "Analyzing %s again: its result can't be read", a.coordinates());
                    }
                }
                return null;
            }, "Read");
        }

        final List<ArtifactScan> scans;
        // which occurrences of providers' classes reached uses resolve to, once the scans are in
        Set<String> servedClasses = null;
        try (Program program = Program.read(artifacts, entryPointSpecs.annotationTypes(), parallel)) {
            // the program is read also when every scan is cached: reachability, availability and
            // failing without entry points come from it and aren't in the scans, so a cached run would
            // differ from a first one
            detectEntryPoints(program);
            availability = availability(program);
            walk(program);
            final DemandCallIndex callers = new DemandCallIndex(program);

            // detect per artifact, interpreting its candidate methods and the callers asked about,
            // with names of registries read from the copy of their class each artifact sees
            final Function<String, Path> jarsByPath = path -> program.artifact(path).jar();
            // providers' registrations, read once: for the names of JCA services in detection, and provider resolution
            final Function<Path, ProviderRegistrations.Registrations> registrations = registrations(program.jars());
            // only scanning needs the names
            final RegistryTables registries = cached.size() == artifacts.size() ? null
                    : new RegistryTables(scanner.registries(), program.classes(), jarsByPath, program.jars(),
                            serviceNames(program, registrations));
            final long t1 = System.currentTimeMillis();
            scans = parallel.apply(program.artifacts(), a -> {
                final ArtifactScan reused = cached.get(a.coordinates());
                if (reused != null) {
                    return new ArtifactScan(reused.analysis().withOutcome(ArtifactAnalysis.Outcome.CACHED), reused.assets(), 0,
                            reused.uses(), reused.served(), reused.installs());
                }
                try {
                    final ArtifactScan scan = scanner.scan(a.jar(), a.coordinates(), a.types(), program.jars(), callers, null,
                            registries == null ? RegistryNames.NONE : registries.of(a.view()));
                    if (resultsDir != null) {
                        InventoryJson.write(scan, resultFile(resultsDir, a.coordinates()));
                    }
                    if (scan.analysis().failedMethods() > 0) {
                        log.debugf("%s: %d methods couldn't be analyzed", a.coordinates(), scan.analysis().failedMethods());
                    }
                    return scan;
                } catch (Exception | LinkageError e) {
                    log.warnf(e, "Failed to analyze %s", a.coordinates());
                    return new ArtifactScan(ArtifactAnalysis.failed(a.coordinates(), String.valueOf(e)), List.of());
                }
            }, "Analyzed");
            int unknownOrigin = 0;
            int withUnknownOrigin = 0;
            for (ArtifactScan s : scans) {
                unknownOrigin += s.unknownOriginReads();
                withUnknownOrigin += s.unknownOriginReads() > 0 ? 1 : 0;
            }
            log.infof("Field reads on objects of unknown origin, which give nothing: %d in %d artifacts scanned in this run",
                    unknownOrigin, withUnknownOrigin);
            servedClasses = resolveProviders(scans, program, registrations);
            log.infof(
                    "Detected in %d ms; questions about callers interpreted %d methods in %d artifacts, reading them %d times,"
                            + " in %d ms over all threads; %d methods summarized for callers in other artifacts",
                    System.currentTimeMillis() - t1, callers.methodsInterpreted(), callers.artifactsInterpreted(),
                    callers.artifactsRead(), callers.millis(), callers.methodsSummarized());
            final int capped = callers.cappedMethods();
            if (capped > 0) {
                log.warnf("Interpretation cap reached for %d methods across caller artifacts; affected values may depend"
                        + " on analysis order", capped);
            }
        }

        // merge, in the order of the artifacts, so that the inventory is the same in every run
        final CryptoInventory.Builder inventory = CryptoInventory.builder();
        if (reachableEntryPoints != null) {
            reachableEntryPoints.forEach(inventory::entryPoint);
            inventory.reachability(reachability);
        } else {
            input.entryPoints().forEach(inventory::entryPoint);
            entryPoints.entryPoints().forEach(inventory::entryPoint);
        }
        if (providerJdk != null) {
            inventory.providerJdk(providerJdk);
        }
        if (availability.any()) {
            final Availability a = availability;
            inventory.availability(l -> unavailable(a, l));
        }
        final Set<String> served = servedClasses;
        for (ArtifactScan s : scans) {
            inventory.artifact(s.analysis());
            if (served == null || s.served().isEmpty()) {
                inventory.addAssets(s.assets());
            } else {
                inventory.addAssets(s.assets(), l -> !s.served().containsKey(l) || served.contains(s.served().get(l)));
            }
        }
        return inventory.build();
    }

    /**
     * Provider resolution: the classes of analyzed providers that reached JCA uses resolve to,
     * whose occurrences that only a JDK callback reads are reported, and no others.
     *
     * @return the classes, or {@code null} if reachability isn't known, and nothing is left out
     */
    private Set<String> resolveProviders(List<ArtifactScan> scans, Program program,
            Function<Path, ProviderRegistrations.Registrations> registrations) {
        final Set<String> asked = new TreeSet<>();
        final List<JcaUse> uses = new ArrayList<>();
        final List<ProviderInstall> installs = new ArrayList<>();
        int conditional = 0;
        for (ArtifactScan s : scans) {
            asked.addAll(s.served().values());
            uses.addAll(s.uses());
            installs.addAll(s.installs());
            conditional += s.served().size();
        }
        if (asked.isEmpty() || reachability == null) {
            return null;
        }
        final long t0 = System.currentTimeMillis();
        // the order providers serve in: the JDK's first, unless reached code inserts one, e.g. before them
        final List<ProviderInstall> reached = installs.stream()
                .filter(i -> reachability.apply(i.at()).reachability() == AssetOccurrence.Reachability.REACHED)
                .toList();
        final boolean inserts = reached.stream().anyMatch(ProviderInstall::inserts);
        final List<ProviderRegistrations.Registrations> jdk = inserts ? null : jdkRegistrations();
        if (jdk != null) {
            providerJdk = JdkProviders.describe(null);
        }
        final ProviderResolution.Result r = ProviderResolution.resolve(uses, asked, reachability, program.classes(),
                path -> program.artifact(path).jar(),
                registrations, jdkProviderNames(), jdk);
        log.infof("Provider order: %s (%d of %d provider installs reached, %d inserting)",
                inserts ? "not known, any provider registering a name may serve it" : "the JDK's providers first",
                reached.size(), installs.size(), reached.stream().filter(ProviderInstall::inserts).count());
        int kept = 0;
        for (ArtifactScan s : scans) {
            kept += (int) s.served().values().stream().filter(r.served()::contains).count();
        }
        log.infof("Provider resolution: %d of %d JCA uses reached, %d names served by the JDK's providers, %d of the other %d"
                + " resolved to registrations of %s; %d of %d occurrences in providers' classes kept, in %d ms",
                r.reached(), r.uses(), r.servedByJdk(), r.resolved(), r.names(), r.providers(), kept, conditional,
                System.currentTimeMillis() - t0);
        if (log.isDebugEnabled()) {
            r.unresolved().forEach((type, names) -> log.debugf("Unresolved %s names: %s", type, names));
        }
        return r.served();
    }

    /**
     * Providers' registrations by JAR, each read once in the run, and kept in the cache directory
     * by JAR content: reading interprets the whole JAR.
     */
    private Function<Path, ProviderRegistrations.Registrations> registrations(JarCache jarCache) {
        registrationsCache = cacheDir == null ? null : new RegistrationsCache(cacheDir.resolve("registrations"), jarCache);
        final Map<Path, ProviderRegistrations.Registrations> read = new ConcurrentHashMap<>();
        final RegistrationsCache cache = registrationsCache;
        return jar -> read.computeIfAbsent(jar, j -> cache == null ? ProviderRegistrations.read(j, jarCache) : cache.read(j));
    }

    /** The running JDK's providers' registrations, from the cache directory if kept there. */
    private synchronized List<ProviderRegistrations.Registrations> jdkRegistrations() {
        if (jdkRegistrations == null) {
            jdkRegistrations = registrationsCache == null ? RegistrationsCache.jdkProviders() : registrationsCache.jdk();
        }
        return jdkRegistrations;
    }

    /**
     * The names of JCA services, as the JDK's providers and those in the analyzed artifacts, any
     * {@code java.security.Provider} subclass's, register them: for a name the translators don't
     * read, another name of its service they do.
     */
    private ServiceNames serviceNames(Program program,
            Function<Path, ProviderRegistrations.Registrations> registrations)
            throws IOException {
        final long t0 = System.currentTimeMillis();
        // the JDK's read while the artifacts' are
        final CompletableFuture<List<ProviderRegistrations.Registrations>> jdk = CompletableFuture
                .supplyAsync(this::jdkRegistrations);
        final List<Path> jars = program.classes().artifactsWithSubtypes("java/security/Provider").stream()
                .map(path -> program.artifact(path).jar()).toList();
        final List<ProviderRegistrations.Registrations> artifacts = parallel.apply(jars, j -> {
            final long t = System.currentTimeMillis();
            final ProviderRegistrations.Registrations r = registrations.apply(j);
            log.debugf("Registrations of %s: %d services, %d aliases, in %d ms", j.getFileName(), r.services().size(),
                    r.aliases().size(), System.currentTimeMillis() - t);
            return r;
        }, "Read registrations of");
        final List<ProviderRegistrations.Registrations> providers = new ArrayList<>(jdk.join());
        providers.addAll(artifacts);
        log.infof("Names of JCA services: the JDK's providers' and those of %d artifacts with providers, read in %d ms",
                jars.size(), System.currentTimeMillis() - t0);
        return new ServiceNames(providers);
    }

    /** The names of the running JDK's providers, as its java.security lists them. */
    private static Set<String> jdkProviderNames() {
        final Set<String> names = new TreeSet<>();
        final Path file = Path.of(System.getProperty("java.home"), "conf", "security", "java.security");
        final Properties p = new Properties();
        try (InputStream in = Files.newInputStream(file)) {
            p.load(in);
        } catch (IOException e) {
            return names;
        }
        for (int n = 1; p.getProperty("security.provider." + n) != null; n++) {
            names.add(p.getProperty("security.provider." + n).trim().split("\\s+")[0]);
        }
        return names;
    }

    /** What can't run because classes it needs are missing, from the missing references the artifacts declare. */
    private static Availability availability(Program program) {
        final long t0 = System.currentTimeMillis();
        final Set<String> referencing = new TreeSet<>();
        final Set<String> missing = new HashSet<>();
        for (Program.Artifact a : program.artifacts()) {
            final Map<String, Set<String>> references = a.declarations().missingReferences();
            referencing.addAll(references.keySet());
            references.values().forEach(missing::addAll);
        }
        final CallGraph callGraph = program.calls();
        final Hierarchy hierarchy = program.classes();
        final Function<String, Collection<String>> callers = key -> {
            final Set<String> classes = new TreeSet<>();
            for (int m : callGraph.methods(key)) {
                for (int caller : callGraph.callers(m)) {
                    final String k = callGraph.methodKey(caller);
                    classes.add(k.substring(0, k.indexOf('.')));
                }
            }
            return classes;
        };
        final Function<String, byte[]> read = c -> {
            final List<String> in = hierarchy.artifacts(c);
            return in.isEmpty() ? null : program.jars().read(program.artifact(in.get(0)).jar(), c);
        };
        final Availability result = Availability.compute(referencing, missing, hierarchy::get, program.classNames(),
                hierarchy::declaring,
                callers, read);
        final int[] counts = result.counts();
        log.infof("Availability: %d classes missing, referenced by %d classes; %d classes walked, %d can't be used,"
                + " %d methods of classes without instances, %d methods with calls that can't run, in %d ms",
                missing.size(), referencing.size(), counts[0], counts[1], counts[2], counts[3],
                System.currentTimeMillis() - t0);
        return result;
    }

    /** The missing classes the code at a location can't run without, or {@code null} if it may run. */
    private static List<String> unavailable(Availability availability, CodeLocation l) {
        if (availability == null || !availability.any()) {
            return null;
        }
        final String method = l.method().className().replace('.', '/') + "." + l.method().name() + l.method().descriptor();
        final MethodId invoked = l.invokedMethod();
        return invoked == null ? availability.stops(method)
                : availability.stops(method, l.line(),
                        invoked.className().replace('.', '/') + "." + invoked.name() + invoked.descriptor());
    }

    /**
     * Walks the call graph from the entry points: the roots detected and supplied, and the
     * callbacks of the classes that become instantiated. With reachability turned off, it stays
     * unknown; turned on, finding no entry point fails the analysis.
     */
    private void walk(Program program) {
        if (!options.reachability()) {
            return;
        }
        final List<EntryPoint> roots = new ArrayList<>(input.entryPoints());
        roots.addAll(entryPoints.entryPoints());
        if (roots.isEmpty()) {
            throw new NoEntryPointsException(applicationArtifacts);
        }
        final long t0 = System.currentTimeMillis();
        final Set<String> runtimeInstantiated = new HashSet<>(entryPoints.instantiated());
        input.instantiatedClasses().forEach(c -> runtimeInstantiated.add(c.replace('.', '/')));
        final CallGraph callGraph = program.calls();
        final ReachabilityWalk walk = new ReachabilityWalk(callGraph, program.classes(), roots, entryPoints.callbacks())
                .skipping(availability == null ? Availability.ALL : availability);
        final Availability unavailable = availability;
        final ReachabilityWalk.Summary summary = walk.walk(runtimeInstantiated);
        reachableEntryPoints = summary.entryPoints();
        reachability = l -> {
            if (l.artifact() == null) {
                return AssetOccurrence.Reach.UNKNOWN;
            }
            final int m = callGraph.method(l.artifact().path(),
                    l.method().className().replace('.', '/') + "." + l.method().name() + l.method().descriptor());
            return walk.isReached(m) && unavailable(unavailable, l) == null
                    ? new AssetOccurrence.Reach(AssetOccurrence.Reachability.REACHED, walk.entryPointsOf(m), walk.pathTo(m))
                    : AssetOccurrence.Reach.NOT_REACHED;
        };
        log.infof("Reached %d of %d methods from %d entry points (%d roots, %d callbacks of instantiated classes),"
                + " %d types instantiated, in %d ms",
                summary.reachedMethods(), callGraph.methodCount(), summary.entryPoints().size(), roots.size(),
                summary.entryPoints().size() - roots.size(), summary.instantiatedTypes(), System.currentTimeMillis() - t0);
    }

    /** Finds the entry points in the application's artifacts, and the classes instantiated without a visible {@code new}. */
    private void detectEntryPoints(Program program) {
        if (!options.reachability()) {
            log.infof("Reachability turned off: entry points aren't searched for, and every finding is reported as unknown");
            entryPoints = new EntryPointDetector.Result(List.of(), Map.of(), Set.of());
            return;
        }
        final List<EntryPointDetector.Artifact> inputs = new ArrayList<>(artifacts.size());
        int application = 0;
        for (Program.Artifact a : program.artifacts()) {
            inputs.add(new EntryPointDetector.Artifact(a.coordinates(), a.application(), a.declarations()));
            if (a.application()) {
                application++;
            }
        }
        applicationArtifacts = application;
        if (application == 0) {
            log.infof("No application artifacts: entry points aren't searched for");
            entryPoints = new EntryPointDetector.Result(List.of(), Map.of(), Set.of());
            return;
        }
        entryPoints = new EntryPointDetector(entryPointSpecs, program.classes()).detect(inputs);
        if (log.isDebugEnabled()) {
            for (EntryPoint e : entryPoints.entryPoints()) {
                log.debugf("Entry point %s %s %s %s, authenticated: %s", e.kind(), e.exposure(), e.address().orElse("-"),
                        e.method(),
                        e.authenticated().map(String::valueOf).orElse("?"));
            }
        }
        log.infof(
                "Found %d entry points in %d application artifacts %s, %d callbacks in %d classes, and %d classes instantiated"
                        + " without a visible new",
                entryPoints.entryPoints().size(), application, EntryPointDetector.summary(entryPoints.entryPoints()),
                entryPoints.callbackCount(), entryPoints.callbacks().size(), entryPoints.instantiated().size());
    }

    /**
     * The directory of this analysis's scans in the cache. Scans are reused only by an analysis
     * with the same build of the tool, and the same artifacts, JARs and dependencies, see {@link
     * CacheKey}.
     */
    private Path resultsDir() throws IOException {
        final List<String> ids = new ArrayList<>(artifacts.size());
        for (InputArtifact a : artifacts) {
            ids.add(a.coordinates() + " " + a.jar() + " " + Files.size(a.jar()) + " "
                    + Files.getLastModifiedTime(a.jar()).toMillis()
                    + " " + a.dependencies().map(Object::toString).orElse("?"));
        }
        return Files.createDirectories(cacheDir).toRealPath().resolve(CacheKey.of(CacheKey.build(), ids));
    }

    private static Path resultFile(Path resultsDir, ArtifactCoordinates a) {
        return resultsDir.resolve(a.path() + ".json");
    }
}
