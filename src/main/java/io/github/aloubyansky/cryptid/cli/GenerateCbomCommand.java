package io.github.aloubyansky.cryptid.cli;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import jakarta.inject.Inject;

import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Hash;
import org.cyclonedx.model.Metadata;
import org.jboss.logging.Logger;

import io.github.aloubyansky.cryptid.AnalysisInput;
import io.github.aloubyansky.cryptid.AnalysisOptions;
import io.github.aloubyansky.cryptid.ArtifactAnalysis;
import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.AssetOccurrence;
import io.github.aloubyansky.cryptid.Cryptid;
import io.github.aloubyansky.cryptid.CryptoAsset;
import io.github.aloubyansky.cryptid.CryptoInventory;
import io.github.aloubyansky.cryptid.InputArtifact;
import io.github.aloubyansky.cryptid.Limits;
import io.github.aloubyansky.cryptid.NoEntryPointsException;
import io.github.aloubyansky.cryptid.cyclonedx.CbomWriter;
import io.github.aloubyansky.cryptid.util.Parallel;
import io.quarkus.picocli.runtime.annotations.TopCommand;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;

/**
 * The {@code cryptid} command: reads a CycloneDX SBOM, resolves the JARs of its Maven components,
 * analyzes their bytecode in two phases (an index of calls across all JARs, then detection per
 * JAR, both in parallel), and writes one CBOM with the crypto assets found, linked to the
 * components whose JARs they occur in. Per-artifact results are kept in the work directory and
 * reused by later runs unless {@code --rescan} is given.
 */
@TopCommand
@Command(name = "cryptid", mixinStandardHelpOptions = true, description = "Generates a CBOM for the Maven components of a CycloneDX SBOM by analyzing the"
        + " bytecode of their JARs with crypto API specifications derived from sonar-cryptography's Java rules", footer = {
                "",
                "JARs are resolved from the local Maven repository and the repositories in ~/.m2/settings.xml,"
                        + " Maven Central by default. Add a repository with a system property before -jar, quoting an id with dots:",
                "  -Dquarkus.maven-resolver.repositories.<id>.url=<url>",
                "e.g. java '-Dquarkus.maven-resolver.repositories.\"repo.jenkins-ci.org\".url=https://repo.jenkins-ci.org/public/'"
                        + " -jar cryptid.jar jenkins.cdx.json"
        })
public class GenerateCbomCommand implements Callable<Integer> {

    private static final Logger log = Logger.getLogger(GenerateCbomCommand.class);

    /** The input SBOM, or {@code null} for a distribution alone. */
    @Parameters(index = "0", arity = "0..1", paramLabel = "SBOM", description = "Input CycloneDX SBOM (JSON or XML); optional with --distribution")
    Path sbomFile;

    /** The distribution to analyze, or {@code null} to read the SBOM's root component's artifact. */
    @Option(names = "--distribution", paramLabel = "FILE", description = "The distribution to analyze, e.g. a ZIP or a WAR: what it bundles is what's analyzed, and every"
            + " SBOM component with a SHA-256 must be in it (default: the SBOM root component's Maven artifact,"
            + " for what it bundles)")
    Path distributionFile;

    /** Where the CBOM is written. */
    @Option(names = { "-o",
            "--output" }, defaultValue = "cbom.json", description = "Output CBOM file (default: ${DEFAULT-VALUE})")
    Path output;

    /** The directory to keep each artifact's result in, or {@code null} for none. */
    @Option(names = "--work-dir", description = "Directory to keep each artifact's result in. Reusing it skips artifacts analyzed"
            + " before by the same build, with the same JARs (default: none)")
    Path workDir;

    /** The number of threads, or {@code null} for one per available CPU. */
    @Option(names = "--threads", description = "Threads resolving and analyzing artifacts (default: the available CPUs)")
    Integer threads;

    /** Whether artifacts already analyzed in the work directory are analyzed again. */
    @Option(names = "--rescan", description = "Re-analyze artifacts already analyzed in --work-dir")
    boolean rescan;

    /** Patterns of the application's artifacts, {@code groupId:artifactId} with {@code *}. */
    @Option(names = "--application", paramLabel = "PATTERN", description = "The application's own artifacts, searched for entry points, as groupId:artifactId with *"
            + " (repeatable; default: those with the SBOM metadata component's groupId)")
    List<String> applicationPatterns;

    /** A file of entry points the user supplies. */
    @Option(names = "--entry-points", paramLabel = "FILE", description = "A YAML file of entry points to add to those detected")
    Path entryPointsFile;

    /** Whether reachability isn't computed. */
    @Option(names = "--no-reachability", description = "Don't compute reachability: report every finding as of unknown reachability, without searching"
            + " for entry points. Without it, a run that finds no entry point fails")
    boolean noReachability;

    /** A file of settings for the program. */
    @Option(names = "--settings", paramLabel = "FILE", description = "A YAML file of settings for the program: the analysis's limits, by name, under 'limits'")
    Path settingsFile;

    /** Limits by name, over those of the settings file. */
    @Option(names = "--limit", paramLabel = "NAME=VALUE", description = "Sets a limit of the analysis, over the settings file's (repeatable); a run names"
            + " the limits that made its result less precise")
    Map<String, Integer> limitValues;

    /** Reads the input SBOM. */
    @Inject
    SbomReader sbomReader;
    /** Resolves the components' JARs. */
    @Inject
    ArtifactResolver resolver;
    /** Merges the per-artifact CBOMs. */
    @Inject
    CbomAssembler assembler;

    /**
     * Components sharing one binary artifact, i.e. with equal coordinates.
     *
     * @param members the components, all with the same {@link MavenComponent#artifactKey()}
     * @param jar the resolved artifact, or {@code null} if it couldn't be resolved
     */
    private record ArtifactGroup(List<MavenComponent> members, Path jar) {
        /**
         * Returns a representative member, whose artifact-related values are the same for all.
         *
         * @return the first member
         */
        MavenComponent first() {
            return members.get(0);
        }
    }

    /**
     * Generates the CBOM: reads the SBOM, resolves the binary artifacts of its Maven components,
     * analyzes them with {@link Cryptid} and writes the CBOM. Results kept in the work directory
     * by an earlier run are reused, unless {@code --rescan} is given.
     *
     * @return {@code 0}; artifacts that can't be resolved or analyzed are logged and skipped. {@code
     *     2} if {@code --no-reachability} is given with {@code --application} or {@code
     *     --entry-points}, or a limit isn't valid, {@code 1} if reachability is computed and no entry point is found
     * @throws Exception if the SBOM can't be read, or the work directory or CBOM can't be written
     */
    @Override
    public Integer call() throws Exception {
        final long start = System.currentTimeMillis();
        if (noReachability && (entryPointsFile != null || applicationPatterns != null && !applicationPatterns.isEmpty())) {
            log.error("--no-reachability contradicts --application and --entry-points, which are for reachability");
            return 2;
        }
        if (sbomFile == null && distributionFile == null) {
            log.error("Give an SBOM, a distribution with --distribution, or both");
            return 2;
        }
        final Limits limits;
        try {
            final Limits ofProgram = settingsFile == null ? Limits.defaults() : SettingsFile.limits(settingsFile);
            limits = limitValues == null ? ofProgram : ofProgram.with(limitValues);
        } catch (IOException | IllegalArgumentException e) {
            log.error(e.getMessage());
            return 2;
        }
        final Bom sbom = sbomFile != null ? sbomReader.read(sbomFile) : withoutSbom(distributionFile);
        final List<MavenComponent> mavenComponents = new ArrayList<>(sbomReader.mavenComponents(sbom));
        final List<SbomReader.Hashed> hashed = sbomReader.hashedComponents(sbom);
        if (sbomFile != null) {
            log.infof("Found %d Maven components in %s, %d components with a SHA-256", mavenComponents.size(), sbomFile,
                    hashed.size());
        }
        final int threadCount = threads != null ? Math.max(1, threads) : Runtime.getRuntime().availableProcessors();
        final Path extractTo = workDir != null ? workDir.resolve("bundled") : Files.createTempDirectory("cryptid-bundled");
        try {
            return generate(start, sbom, mavenComponents, hashed, threadCount, extractTo, limits);
        } finally {
            if (workDir == null) {
                deleteRecursively(extractTo);
            }
        }
    }

    /** Generates the CBOM once the inputs are read; bundled JARs are extracted into a directory. */
    private Integer generate(long start, Bom sbom, List<MavenComponent> mavenComponents, List<SbomReader.Hashed> hashed,
            int threadCount, Path extractTo, Limits limits) throws Exception {
        // the file whose bundled JARs are what ships: the distribution, else the root component's artifact
        final Path bundling = distributionFile != null ? distributionFile : rootArtifact(sbom);
        if (distributionFile == null && bundling != null) {
            final String expected = sha256(sbom.getMetadata().getComponent());
            if (expected != null && !Distribution.sha256(bundling).equals(expected)) {
                log.errorf("The SBOM doesn't match its root component's artifact: %s isn't the SHA-256 the SBOM gives, %s",
                        bundling, expected);
                return 3;
            }
        }
        Distribution distribution = null;
        if (bundling != null) {
            final long t0 = System.currentTimeMillis();
            distribution = Distribution.read(bundling, extractTo);
            log.infof("Read %s: %d bundled JARs, in %d ms", bundling.getFileName(), distribution.jars().size(),
                    System.currentTimeMillis() - t0);
        }
        if (distributionFile != null) {
            final Distribution d = distribution;
            final List<SbomReader.Hashed> unmatched = hashed.stream().filter(h -> !d.has(h.sha256())).toList();
            if (!unmatched.isEmpty()) {
                log.errorf("The SBOM doesn't match the distribution: %d of its %d components with a SHA-256 aren't in %s,"
                        + " e.g. %s", unmatched.size(), hashed.size(), distributionFile,
                        unmatched.stream().limit(5).map(h -> name(h.component()) + " " + h.sha256()).toList());
                return 3;
            }
        }

        // the SHA-256 of each Maven component with one; Maven JARs the SBOM nests with a hash are files of their own
        final Map<String, String> shaByRef = new HashMap<>();
        final Set<String> refs = new HashSet<>();
        mavenComponents.forEach(c -> refs.add(c.bomRef()));
        final Set<String> claimed = new HashSet<>();
        for (SbomReader.Hashed h : hashed) {
            claimed.add(h.sha256());
            if (h.maven() != null) {
                shaByRef.put(h.maven().bomRef(), h.sha256());
                if (refs.add(h.maven().bomRef())) {
                    mavenComponents.add(h.maven());
                }
            } else if (distribution != null && distribution.jar(h.sha256()) != null) {
                // a JAR that is no Maven artifact, e.g. the code Quarkus generates when it builds a distribution
                final MavenComponent file = MavenComponent.file(h.component());
                if (refs.add(file.bomRef())) {
                    mavenComponents.add(file);
                    shaByRef.put(file.bomRef(), h.sha256());
                }
            }
        }
        // bundled JARs no component claims: identified by their own pom.properties, else not analyzed yet
        if (distribution != null) {
            final Set<String> seen = new HashSet<>();
            final List<String> unidentified = new ArrayList<>();
            int selfIdentified = 0;
            for (Distribution.Bundled b : distribution.jars()) {
                if (claimed.contains(b.sha256()) || !seen.add(b.sha256())) {
                    continue;
                }
                if (b.coordinates().size() == 1) {
                    final MavenComponent c = selfIdentified(b.coordinates().get(0), b.sha256());
                    if (refs.add(c.bomRef())) {
                        mavenComponents.add(c);
                        shaByRef.put(c.bomRef(), b.sha256());
                        selfIdentified++;
                    }
                } else {
                    unidentified.add(b.path());
                }
            }
            if (selfIdentified > 0 || !unidentified.isEmpty()) {
                log.infof("Bundled JARs no SBOM component names: %d identified by their pom.properties, %d not analyzed,"
                        + " having no single pom.properties, e.g. %s", selfIdentified, unidentified.size(),
                        unidentified.stream().limit(5).toList());
            }
        }

        // components with equal coordinates share their binary artifact
        final Map<String, List<MavenComponent>> byArtifact = new LinkedHashMap<>();
        int notJars = 0;
        for (MavenComponent c : mavenComponents) {
            if (!"jar".equals(c.extension())) {
                notJars++;
                continue;
            }
            byArtifact.computeIfAbsent(c.artifactKey(), k -> new ArrayList<>(1)).add(c);
        }
        if (notJars > 0) {
            log.infof("Skipping %d components that aren't JARs", notJars);
        }

        // 1. the binary artifacts: bundled where the distribution has them, else resolved and checked against their hashes
        final Distribution d = distribution;
        final List<String> mismatched = Collections.synchronizedList(new ArrayList<>());
        final AtomicInteger bundled = new AtomicInteger();
        final List<ArtifactGroup> groups = new Parallel(threadCount).apply(
                new ArrayList<>(byArtifact.values()),
                members -> {
                    final String sha = members.stream().map(c -> shaByRef.get(c.bomRef())).filter(x -> x != null).findFirst()
                            .orElse(null);
                    final Distribution.Bundled b = d == null || sha == null ? null : d.jar(sha);
                    if (b != null) {
                        bundled.incrementAndGet();
                        return new ArtifactGroup(members, b.file());
                    }
                    final Path jar = resolver.resolve(members.get(0).binaryArtifact()).orElse(null);
                    if (jar != null && sha != null && !Distribution.sha256(jar).equals(sha)) {
                        mismatched.add(members.get(0).key() + " " + sha);
                        return new ArtifactGroup(members, null);
                    }
                    return new ArtifactGroup(members, jar);
                },
                "Resolved");
        if (!mismatched.isEmpty()) {
            log.errorf(
                    "The SBOM doesn't match the artifacts: %d resolved artifacts differ from their SHA-256 in the SBOM, e.g. %s",
                    mismatched.size(), mismatched.stream().sorted().limit(5).toList());
            return 3;
        }
        final List<ArtifactGroup> found = groups.stream().filter(g -> g.jar() != null).toList();
        if (found.size() < groups.size()) {
            log.warnf("Resolved %d of %d artifacts, %d of them bundled; the others, named above, aren't analyzed",
                    found.size(), groups.size(), bundled.get());
        } else {
            log.infof("Resolved %d of %d artifacts, %d of them bundled", found.size(), groups.size(), bundled.get());
        }
        final List<ArtifactGroup> resolved = asLoaded(found, extractTo);

        // 2. analyze them
        final Cryptid.Builder cryptid = Cryptid.builder();
        if (workDir != null) {
            log.infof("Work directory: %s", workDir);
            cryptid.cacheDirectory(workDir);
        }
        final AnalysisInput.Builder input = AnalysisInput.builder()
                .artifacts(inputs(sbom, resolved, noReachability ? c -> false : application(sbom)));
        if (entryPointsFile != null) {
            EntryPointsFile.read(entryPointsFile).forEach(input::entryPoint);
        }
        final CryptoInventory inventory;
        try {
            inventory = cryptid.build().analyze(input.build(), AnalysisOptions.builder()
                    .threads(threadCount)
                    .rescan(rescan)
                    .reachability(!noReachability)
                    .limits(limits)
                    .build());
        } catch (NoEntryPointsException e) {
            log.errorf("%s. Name the application's artifacts with --application, supply entry points with --entry-points,"
                    + " or report every finding without reachability with --no-reachability", e.getMessage());
            return 1;
        }
        int analyzed = 0;
        int cached = 0;
        int failed = 0;
        long classes = 0;
        for (ArtifactAnalysis a : inventory.artifacts()) {
            switch (a.outcome()) {
                case ANALYZED -> {
                    analyzed++;
                    classes += a.classes();
                }
                case CACHED -> cached++;
                case FAILED -> failed++;
            }
        }
        log.infof("Analyzed %d artifacts (%d classes), %d reused from the work directory, %d failed",
                analyzed, classes, cached, failed);

        // 3. write the CBOM
        final CbomAssembler.Result result = assembler.assemble(sbom, resolved.stream().map(ArtifactGroup::members).toList(),
                inventory);
        CbomWriter.write(result.bom(), output);
        logReachability(inventory);
        log.infof(
                "Wrote CBOM to %s: %d findings in %d components, total time %ds",
                output,
                result.findings(),
                result.componentsWithAssets(),
                (System.currentTimeMillis() - start) / 1000);
        return 0;
    }

    /**
     * Puts the classes a JAR that is no Maven artifact has in common with artifacts in place of
     * theirs: it was made for this application, as Quarkus' {@code transformed-bytecode.jar}, and its
     * changed copies are what the application loads. They're analyzed as the artifacts' classes, where
     * a reader knows them, and the originals, which never run, aren't. The JAR keeps its other
     * classes, and is left out if it has none.
     */
    private static List<ArtifactGroup> asLoaded(List<ArtifactGroup> resolved, Path extractTo) throws IOException {
        final List<ArtifactGroup> result = new ArrayList<>(resolved);
        for (ArtifactGroup file : resolved) {
            if (!file.first().isFile()) {
                continue;
            }
            final Set<String> own = Distribution.classEntries(file.jar());
            final Set<String> copies = new HashSet<>();
            int changed = 0;
            for (int i = 0; i < result.size() && !own.isEmpty(); i++) {
                final ArtifactGroup g = result.get(i);
                if (g.first().isFile()) {
                    continue;
                }
                final Set<String> common = Distribution.classEntries(g.jar());
                common.retainAll(own);
                if (!common.isEmpty()) {
                    copies.addAll(common);
                    result.set(i, new ArtifactGroup(g.members(), Distribution.replacing(g.jar(), common, file.jar(),
                            extractTo)));
                    changed++;
                }
            }
            if (!copies.isEmpty()) {
                log.infof("%s: its %d copies of classes of %d artifacts are analyzed in place of theirs",
                        name(file.first().sbomComponent()), copies.size(), changed);
            }
            final int at = result.indexOf(file);
            if (copies.size() == own.size()) {
                result.remove(at);
            } else if (!copies.isEmpty()) {
                result.set(at, new ArtifactGroup(file.members(), Distribution.replacing(file.jar(), copies, null, extractTo)));
            }
        }
        return result;
    }

    /**
     * The root component's Maven artifact, whatever its type, for what it bundles; {@code null} if
     * the root isn't a Maven component or can't be resolved.
     */
    private Path rootArtifact(Bom sbom) {
        final Component root = sbom.getMetadata() == null ? null : sbom.getMetadata().getComponent();
        final MavenComponent mc = root == null ? null : SbomReader.toMavenComponent(root);
        return mc == null ? null : resolver.resolve(mc.binaryArtifact()).orElse(null);
    }

    /** An SBOM of a distribution alone: its file as the metadata component, and no components. */
    private static Bom withoutSbom(Path distribution) {
        final Component root = new Component();
        root.setType(Component.Type.APPLICATION);
        root.setName(distribution.getFileName().toString());
        root.setBomRef("distribution");
        root.addHash(new Hash(Hash.Algorithm.SHA_256, Distribution.sha256(distribution)));
        final Metadata metadata = new Metadata();
        metadata.setComponent(root);
        final Bom bom = new Bom();
        bom.setMetadata(metadata);
        return bom;
    }

    /** A bundled JAR no SBOM component names, identified by its pom.properties. */
    private static MavenComponent selfIdentified(String gav, String sha256) {
        final String[] p = gav.split(":", 3);
        final String purl = "pkg:maven/" + p[0] + "/" + p[1] + "@" + p[2];
        final Component c = new Component();
        c.setType(Component.Type.LIBRARY);
        c.setGroup(p[0]);
        c.setName(p[1]);
        c.setVersion(p[2]);
        c.setPurl(purl);
        c.setBomRef(purl);
        c.addHash(new Hash(Hash.Algorithm.SHA_256, sha256));
        return new MavenComponent(p[0], p[1], null, null, p[2], c);
    }

    /** A component's SHA-256, lower-case, or {@code null} if it has none. */
    private static String sha256(Component c) {
        if (c.getHashes() != null) {
            for (Hash h : c.getHashes()) {
                if ("SHA-256".equalsIgnoreCase(h.getAlgorithm()) && h.getValue() != null) {
                    return h.getValue().toLowerCase(Locale.ROOT);
                }
            }
        }
        return null;
    }

    /** A component's name for messages: its purl, else its name. */
    private static String name(Component c) {
        return c.getPurl() != null ? c.getPurl() : c.getName();
    }

    private static void deleteRecursively(Path dir) throws IOException {
        if (!Files.exists(dir)) {
            return;
        }
        try (Stream<Path> files = Files.walk(dir)) {
            for (Path f : files.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(f);
            }
        }
    }

    /** Logs how many occurrences and assets are reached, unless reachability is unknown. */
    private static void logReachability(CryptoInventory inventory) {
        final Map<AssetOccurrence.Reachability, Integer> occurrences = new EnumMap<>(AssetOccurrence.Reachability.class);
        int reachedAssets = 0;
        for (CryptoAsset a : inventory.assets()) {
            boolean reached = false;
            for (AssetOccurrence o : a.occurrences()) {
                occurrences.merge(o.reachability(), 1, Integer::sum);
                reached |= o.reachability() == AssetOccurrence.Reachability.REACHED;
            }
            if (reached) {
                reachedAssets++;
            }
        }
        if (occurrences.keySet().equals(Set.of(AssetOccurrence.Reachability.UNKNOWN))) {
            return;
        }
        log.infof("Reachability: %d occurrences reached, %d not reached; %d of %d assets reached",
                occurrences.getOrDefault(AssetOccurrence.Reachability.REACHED, 0),
                occurrences.getOrDefault(AssetOccurrence.Reachability.NOT_REACHED, 0),
                reachedAssets, inventory.assets().size());
    }

    /**
     * Turns the resolved artifacts into the analysis's input, with their dependencies from the
     * SBOM's graph. A dependency that isn't analyzed, e.g. a POM, is looked through to the
     * analyzed artifacts it depends on; an artifact one of whose components is missing from the
     * graph has unknown dependencies.
     *
     * @param sbom the SBOM
     * @param resolved the resolved artifacts
     * @return one input per artifact, in the same order
     */
    /**
     * Which artifacts are the application's: those matching {@code --application}, else those with
     * the SBOM's metadata component's {@code groupId}, else none.
     *
     * @param sbom the SBOM
     * @return tests a component's coordinates
     */
    private Predicate<MavenComponent> application(Bom sbom) {
        final List<Pattern> patterns = new ArrayList<>();
        if (applicationPatterns != null && !applicationPatterns.isEmpty()) {
            for (String p : applicationPatterns) {
                final String gav = p.contains(":") ? p : p + ":*";
                patterns.add(Pattern.compile(Pattern.quote(gav).replace("*", "\\E.*\\Q")));
            }
            log.infof("Application artifacts: %s", applicationPatterns);
        } else {
            final Component root = sbom.getMetadata() == null ? null : sbom.getMetadata().getComponent();
            final MavenComponent mc = root == null ? null : SbomReader.toMavenComponent(root);
            final String group = mc != null ? mc.groupId() : root == null ? null : root.getGroup();
            if (group == null || group.isBlank()) {
                log.infof(
                        "No application artifacts: the SBOM's metadata component has no groupId; name them with --application");
                return c -> false;
            }
            patterns.add(Pattern.compile(Pattern.quote(group + ":") + ".*"));
            log.infof(
                    "Application artifacts: those with groupId %s, the SBOM metadata component's; name others with --application",
                    group);
        }
        // nobody else published a JAR that is no Maven artifact: it was made for this application
        return c -> c.isFile() || patterns.stream().anyMatch(p -> p.matcher(c.groupId() + ":" + c.artifactId()).matches());
    }

    private static List<InputArtifact> inputs(Bom sbom, List<ArtifactGroup> resolved, Predicate<MavenComponent> application) {
        final Map<String, List<String>> direct = new SbomReader().directDependencies(sbom);
        final Map<String, ArtifactCoordinates> analyzed = new HashMap<>();
        resolved.forEach(g -> g.members().forEach(c -> {
            if (c.bomRef() != null) {
                analyzed.put(c.bomRef(), g.first().coordinates());
            }
        }));
        final List<InputArtifact> inputs = new ArrayList<>(resolved.size());
        for (ArtifactGroup g : resolved) {
            Set<ArtifactCoordinates> deps = new LinkedHashSet<>();
            for (MavenComponent c : g.members()) {
                if (!direct.containsKey(c.bomRef())) {
                    deps = null;
                    break;
                }
                final Set<String> visited = new HashSet<>();
                final Deque<String> todo = new ArrayDeque<>(direct.get(c.bomRef()));
                while (!todo.isEmpty()) {
                    final String ref = todo.pop();
                    if (!visited.add(ref)) {
                        continue;
                    }
                    final ArtifactCoordinates dep = analyzed.get(ref);
                    if (dep != null) {
                        deps.add(dep);
                    } else {
                        todo.addAll(direct.getOrDefault(ref, List.of()));
                    }
                }
            }
            inputs.add(InputArtifact.builder(g.first().coordinates(), g.jar())
                    .dependencies(deps == null ? null : List.copyOf(deps))
                    .application(g.members().stream().anyMatch(application))
                    .build());
        }
        return inputs;
    }
}
