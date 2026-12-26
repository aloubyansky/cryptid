package io.github.aloubyansky.cryptid.analysis;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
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
import io.github.aloubyansky.cryptid.CryptoInventory;
import io.github.aloubyansky.cryptid.InputArtifact;
import io.github.aloubyansky.cryptid.bytecode.DemandCallIndex;
import io.github.aloubyansky.cryptid.bytecode.JdkProviders;
import io.github.aloubyansky.cryptid.bytecode.ProviderRegistrations;
import io.github.aloubyansky.cryptid.detection.JcaUse;
import io.github.aloubyansky.cryptid.program.JarCache;
import io.github.aloubyansky.cryptid.program.Program;
import io.github.aloubyansky.cryptid.reach.ProgramReach;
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

        final ProgramReach reach;
        final List<ArtifactScan> scans;
        // which occurrences of providers' classes reached uses resolve to, once the scans are in
        Set<String> servedClasses = null;
        try (Program program = Program.read(artifacts, entryPointSpecs.annotationTypes(), parallel)) {
            // the program is read also when every scan is cached: reachability, availability and
            // failing without entry points come from it and aren't in the scans, so a cached run would
            // differ from a first one
            reach = ProgramReach.of(program, input, options, entryPointSpecs);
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
            servedClasses = resolveProviders(scans, program, reach, registrations);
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
        reach.entryPoints().forEach(inventory::entryPoint);
        inventory.reachability(reach::at);
        inventory.availability(reach::missingFor);
        if (providerJdk != null) {
            inventory.providerJdk(providerJdk);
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
    private Set<String> resolveProviders(List<ArtifactScan> scans, Program program, ProgramReach reach,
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
        if (asked.isEmpty() || !reach.isKnown()) {
            return null;
        }
        final long t0 = System.currentTimeMillis();
        // the order providers serve in: the JDK's first, unless reached code inserts one, e.g. before them
        final List<ProviderInstall> reached = installs.stream()
                .filter(i -> reach.at(i.at()).reachability() == AssetOccurrence.Reachability.REACHED)
                .toList();
        final boolean inserts = reached.stream().anyMatch(ProviderInstall::inserts);
        final List<ProviderRegistrations.Registrations> jdk = inserts ? null : jdkRegistrations();
        if (jdk != null) {
            providerJdk = JdkProviders.describe(null);
        }
        final ProviderResolution.Result r = ProviderResolution.resolve(uses, asked, reach::at, program.classes(),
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
