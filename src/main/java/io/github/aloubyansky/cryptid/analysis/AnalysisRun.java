package io.github.aloubyansky.cryptid.analysis;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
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
import io.github.aloubyansky.cryptid.spec.Specs;
import io.github.aloubyansky.cryptid.util.Parallel;

/**
 * One analysis of a set of artifacts. Their {@link Program} is read without interpreting it, and
 * what of it can run is found. Then the JARs are scanned in parallel, in turns of asking and
 * interpreting: only their candidate methods and what their values depend on are interpreted, and
 * the callers that questions about values passed in are asked about. The scans are merged into the inventory in the order of
 * the
 * artifacts. Scans kept in the cache directory are reused; the program is read also when every artifact's
 * scan is there, since what is reached and what can't run depend on all artifacts and aren't kept
 * with them.
 */
public final class AnalysisRun {

    private static final Logger log = Logger.getLogger(AnalysisRun.class);

    private final Specs specs;
    private final Path cacheDir;
    private final AnalysisOptions options;
    private final AnalysisInput input;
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
        this.specs = specs;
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
        try (Program program = Program.read(artifacts, specs.entryPoints().annotationTypes(), parallel)) {
            // the program is read also when every scan is cached: reachability, availability and
            // failing without entry points come from it and aren't in the scans, so a cached run would
            // differ from a first one
            final Providers providers = providers(program);
            reach = ProgramReach.of(program, input, options, specs.entryPoints(),
                    options.reachability() ? providers.creations(parallel) : List.of());
            final DemandCallIndex callers = new DemandCallIndex(program, BytecodeScanner.orderOf(specs), reach::mayRun);

            // not needed when every scan is cached, nor are the names it translates with
            final BytecodeScanner scanner = cached.size() == artifacts.size() ? null
                    : new BytecodeScanner(specs, program, callers, new RegistryTables(specs.cryptoApis().registries(), program,
                            providers.names(parallel))::of);
            final long t1 = System.currentTimeMillis();
            scans = scan(program, callers, scanner, cached, resultsDir);
            int unknownOrigin = 0;
            int withUnknownOrigin = 0;
            for (ArtifactScan s : scans) {
                unknownOrigin += s.unknownOriginReads();
                withUnknownOrigin += s.unknownOriginReads() > 0 ? 1 : 0;
            }
            log.infof("Field reads on objects of unknown origin, which give nothing: %d in %d artifacts scanned in this run",
                    unknownOrigin, withUnknownOrigin);
            if (scanner != null) {
                final BytecodeScanner.LeftOut leftOut = scanner.leftOut();
                log.infof("Left out in this run: %d names their API would reject, the sizes of %d findings as which of"
                        + " several algorithms each is of isn't known, and alternatives of %d findings with too many",
                        leftOut.rejectedNames(), leftOut.unpairedFindings(), leftOut.limitedFindings());
            }
            served = resolve(providers, scans, reach);
            log.infof(
                    "Detected in %d ms, interpreting %d methods of %d artifacts in %d rounds, %d ms over all threads;"
                            + " %d methods summarized for callers in other artifacts",
                    System.currentTimeMillis() - t1, callers.methodsInterpreted(), callers.artifactsInterpreted(),
                    callers.rounds(), callers.millis(), callers.methodsSummarized());
            log.debugf("Values coming down to a call another way than the first, which is the one followed: %d",
                    callers.otherWays());
            callers.cappedMethods().forEach((artifact, methods) -> log.warnf(
                    "%s: interpretation cap reached for %d methods; affected values may depend on analysis order",
                    artifact, methods));
        }

        return InventoryMerge.merge(scans, reach, served);
    }

    /**
     * Scans the artifacts without a cached scan. They ask about the program's methods, each going on
     * as far as what's interpreted allows, and what they lack is interpreted for all of them in a
     * round, until every scan is done.
     *
     * @return the scans, in the order of the artifacts
     */
    private List<ArtifactScan> scan(Program program, DemandCallIndex callers, BytecodeScanner scanner,
            Map<ArtifactCoordinates, ArtifactScan> cached, Path resultsDir) throws IOException {
        final Map<ArtifactCoordinates, ArtifactScan> scans = new ConcurrentHashMap<>();
        List<BytecodeScanner.Scanning> open = new ArrayList<>();
        for (Program.Artifact a : program.artifacts()) {
            final ArtifactScan reused = cached.get(a.coordinates());
            if (reused == null) {
                open.add(scanner.start(a));
            } else {
                scans.put(a.coordinates(), new ArtifactScan(reused.analysis().withOutcome(ArtifactAnalysis.Outcome.CACHED),
                        reused.assets(), 0, reused.uses(), reused.served(), reused.installs()));
            }
        }
        while (!open.isEmpty()) {
            final long t0 = System.nanoTime();
            parallel.apply(open, s -> {
                proceed(s, resultsDir).ifPresent(scan -> scans.put(s.artifact().coordinates(), scan));
                return null;
            });
            open = open.stream().filter(s -> !scans.containsKey(s.artifact().coordinates())).toList();
            final long t1 = System.nanoTime();
            if (open.isEmpty()) {
                log.debugf("Asked in %d ms", (t1 - t0) / 1_000_000);
                break;
            }
            try {
                if (!callers.round(parallel)) {
                    throw new IllegalStateException("Scans left open with nothing to interpret: " + open.size());
                }
            } catch (IOException e) {
                if (Thread.currentThread().isInterrupted()) {
                    throw e;
                }
                // what they lack won't be there; those done don't depend on it
                for (BytecodeScanner.Scanning s : open) {
                    scans.put(s.artifact().coordinates(), failed(s.artifact(), e));
                }
                break;
            }
            log.debugf("Asked in %d ms, round %d in %d ms for %d artifacts", (t1 - t0) / 1_000_000, callers.rounds(),
                    (System.nanoTime() - t1) / 1_000_000, open.size());
        }
        return program.artifacts().stream().map(a -> scans.get(a.coordinates())).toList();
    }

    /** Goes on with a scan, keeping it in the results directory once it's done. */
    private static Optional<ArtifactScan> proceed(BytecodeScanner.Scanning scanning, Path resultsDir) {
        final ArtifactCoordinates artifact = scanning.artifact().coordinates();
        try {
            final Optional<ArtifactScan> scan = scanning.proceed();
            if (scan.isPresent()) {
                if (resultsDir != null) {
                    InventoryJson.write(scan.get(), resultFile(resultsDir, artifact));
                }
                if (scan.get().analysis().failedMethods() > 0) {
                    log.debugf("%s: %d methods couldn't be analyzed", artifact, scan.get().analysis().failedMethods());
                }
            }
            return scan;
        } catch (Exception | LinkageError e) {
            return Optional.of(failed(scanning.artifact(), e));
        }
    }

    private static ArtifactScan failed(Program.Artifact artifact, Throwable e) {
        log.warnf(e, "Failed to analyze %s", artifact.coordinates());
        return new ArtifactScan(ArtifactAnalysis.failed(artifact.coordinates(), String.valueOf(e)), List.of());
    }

    /** The program's providers, their registrations kept in the cache directory, as reading them interprets the whole JAR. */
    private Providers providers(Program program) {
        if (cacheDir == null) {
            return new Providers(program, j -> ProviderRegistrations.read(program.models(j)), RegistrationsCache::jdkProviders);
        }
        final RegistrationsCache cache = new RegistrationsCache(cacheDir.resolve("registrations"), program::models);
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
            s.served().values().forEach(byLocation -> byLocation.values().forEach(asked::addAll));
        }
        return providers.resolve(uses, installs, asked, reach);
    }

    /**
     * The directory of this analysis's scans in the cache. Scans are reused only by an analysis
     * with the same build of the tool, the same artifacts, JARs and dependencies, and the same entry points
     * given, see {@link CacheKey}.
     */
    private Path resultsDir() throws IOException {
        final List<String> ids = new ArrayList<>(artifacts.size());
        for (InputArtifact a : artifacts) {
            ids.add(a.coordinates() + " " + a.jar() + " " + Files.size(a.jar()) + " "
                    + Files.getLastModifiedTime(a.jar()).toMillis()
                    + " " + a.dependencies().map(Object::toString).orElse("?"));
        }
        // what may run decides whose stores an object's fields hold
        ids.add("reachability " + options.reachability());
        input.entryPoints().forEach(e -> ids.add("entry point " + e.method()));
        input.instantiatedClasses().forEach(c -> ids.add("instantiated " + c));
        return Files.createDirectories(cacheDir).toRealPath().resolve(CacheKey.of(CacheKey.build(), ids));
    }

    private static Path resultFile(Path resultsDir, ArtifactCoordinates a) {
        return resultsDir.resolve(a.path() + ".json");
    }
}
