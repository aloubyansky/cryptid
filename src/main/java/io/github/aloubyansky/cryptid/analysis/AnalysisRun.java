package io.github.aloubyansky.cryptid.analysis;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import org.jboss.logging.Logger;

import io.github.aloubyansky.cryptid.AnalysisInput;
import io.github.aloubyansky.cryptid.AnalysisOptions;
import io.github.aloubyansky.cryptid.ArtifactAnalysis;
import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.CryptoInventory;
import io.github.aloubyansky.cryptid.InputArtifact;
import io.github.aloubyansky.cryptid.bytecode.DemandCallIndex;
import io.github.aloubyansky.cryptid.jca.JcaUse;
import io.github.aloubyansky.cryptid.jca.ProviderInstall;
import io.github.aloubyansky.cryptid.jca.ProviderRegistrations;
import io.github.aloubyansky.cryptid.jca.Providers;
import io.github.aloubyansky.cryptid.jca.RegistryTables;
import io.github.aloubyansky.cryptid.jca.Served;
import io.github.aloubyansky.cryptid.program.Program;
import io.github.aloubyansky.cryptid.reach.ProgramReach;
import io.github.aloubyansky.cryptid.scan.ArtifactScan;
import io.github.aloubyansky.cryptid.scan.BytecodeScanner;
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
        final Served served;
        try (Program program = Program.read(artifacts, entryPointSpecs.annotationTypes(), parallel)) {
            // the program is read also when every scan is cached: reachability, availability and
            // failing without entry points come from it and aren't in the scans, so a cached run would
            // differ from a first one
            reach = ProgramReach.of(program, input, options, entryPointSpecs);
            final DemandCallIndex callers = new DemandCallIndex(program);

            // detect per artifact, interpreting its candidate methods and the callers asked about,
            // with names of registries read from the copy of their class each artifact sees
            final Providers providers = providers(program);
            // only scanning needs the names
            final RegistryTables registries = cached.size() == artifacts.size() ? null
                    : new RegistryTables(scanner.registries(), program, providers.names(parallel));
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
            served = resolve(providers, scans, reach);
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
        served.jdk().ifPresent(inventory::providerJdk);
        for (ArtifactScan s : scans) {
            inventory.artifact(s.analysis());
            if (s.served().isEmpty()) {
                inventory.addAssets(s.assets());
            } else {
                // an occurrence only a JDK callback on a provider's class reads is reported if the class serves a reached use
                inventory.addAssets(s.assets(), l -> !s.served().containsKey(l) || served.mayServe(s.served().get(l)));
            }
        }
        return inventory.build();
    }

    /** The program's providers, their registrations kept in the cache directory, as reading them interprets the whole JAR. */
    private Providers providers(Program program) {
        if (cacheDir == null) {
            return new Providers(program, j -> ProviderRegistrations.read(j, program.jars()), RegistrationsCache::jdkProviders);
        }
        final RegistrationsCache cache = new RegistrationsCache(cacheDir.resolve("registrations"), program.jars());
        return new Providers(program, cache::read, cache::jdk);
    }

    /** Resolves the uses of all scans to the providers' classes serving them. */
    private static Served resolve(Providers providers, List<ArtifactScan> scans, ProgramReach reach) {
        final List<JcaUse> uses = new ArrayList<>();
        final List<ProviderInstall> installs = new ArrayList<>();
        final List<String> asked = new ArrayList<>();
        for (ArtifactScan s : scans) {
            uses.addAll(s.uses());
            installs.addAll(s.installs());
            asked.addAll(s.served().values());
        }
        return providers.resolve(uses, installs, asked, reach);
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
