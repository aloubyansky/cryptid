package io.github.aloubyansky.cryptid.scan;

import java.io.IOException;
import java.lang.constant.MethodTypeDesc;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Function;
import java.util.function.Predicate;

import org.jboss.logging.Logger;

import io.github.aloubyansky.cryptid.ArtifactAnalysis;
import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.AssetOccurrence;
import io.github.aloubyansky.cryptid.CodeLocation;
import io.github.aloubyansky.cryptid.CryptoInventory;
import io.github.aloubyansky.cryptid.MethodId;
import io.github.aloubyansky.cryptid.bytecode.Analyzer;
import io.github.aloubyansky.cryptid.bytecode.ArtifactDeclarations;
import io.github.aloubyansky.cryptid.bytecode.CallGraph;
import io.github.aloubyansky.cryptid.bytecode.CallResolver;
import io.github.aloubyansky.cryptid.bytecode.CallSite;
import io.github.aloubyansky.cryptid.bytecode.ExternalReturns;
import io.github.aloubyansky.cryptid.bytecode.Flow;
import io.github.aloubyansky.cryptid.bytecode.Hierarchy;
import io.github.aloubyansky.cryptid.bytecode.JarCache;
import io.github.aloubyansky.cryptid.bytecode.JarMethods;
import io.github.aloubyansky.cryptid.bytecode.JarModels;
import io.github.aloubyansky.cryptid.bytecode.MethodFacts;
import io.github.aloubyansky.cryptid.bytecode.MethodSource;
import io.github.aloubyansky.cryptid.bytecode.Types;
import io.github.aloubyansky.cryptid.detection.CryptoDetector;
import io.github.aloubyansky.cryptid.detection.Finding;
import io.github.aloubyansky.cryptid.model.CryptoAssetModeler;
import io.github.aloubyansky.cryptid.model.ModeledFinding;
import io.github.aloubyansky.cryptid.spec.CryptoApiMatcher;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs;
import io.github.aloubyansky.cryptid.spec.CryptoImplementationSpecs;
import io.github.aloubyansky.cryptid.spec.RegistryNames;

/**
 * Detects cryptographic assets in a binary JAR by analyzing its bytecode with the crypto API
 * specs, models them with sonar-cryptography's translation, and returns them as an {@link
 * ArtifactScan}. No source code and no SonarSource analyzer is involved.
 *
 * <p>
 * When values passed between artifacts are to be resolved, first {@link #read} every JAR into a
 * shared class table and call graph, then {@link #scan} each JAR with a {@link CallResolver} over
 * them, such as {@code DemandCallIndex}.
 *
 * <p>
 * Thread-safe: specs are immutable and shared, and each thread uses its own translation
 * pipeline, so several JARs can be read or scanned concurrently.
 */
public final class BytecodeScanner {

    private static final Logger log = Logger.getLogger(BytecodeScanner.class);

    private final CryptoApiMatcher matcher;
    /** Binary names of the types crypto is implemented through: occurrences in their subtypes are provisions. */
    private final Set<String> implementationTypes;
    private final int apiCount;
    private final ThreadLocal<CryptoAssetModeler> modelers = ThreadLocal.withInitial(() -> {
        try {
            return new CryptoAssetModeler();
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException("Failed to load sonar-cryptography's Java translators", e);
        }
    });

    /**
     * Loads the crypto API specs.
     *
     * @throws IllegalStateException if they can't be loaded
     */
    public BytecodeScanner() {
        try {
            final CryptoApiSpecs specs = CryptoApiSpecs.load();
            this.matcher = new CryptoApiMatcher(specs);
            this.implementationTypes = Set.copyOf(CryptoImplementationSpecs.load().implementationTypes());
            this.apiCount = specs.apis().size();
        } catch (IOException e) {
            throw new IllegalStateException("Failed to load the crypto API specs", e);
        }
    }

    /**
     * Describes what detection uses, for logging.
     *
     * @return e.g. {@code 515 crypto API specs}
     */
    public String specSummary() {
        return apiCount + " crypto API specs";
    }

    /**
     * The methods of a JAR that may contain crypto events: those calling a specified API, with
     * their call sites from the final round of the field fixpoint. Detecting on them gives the same
     * findings as analyzing the whole JAR.
     *
     * @param methods the methods that {@link CryptoDetector#mayDetect may contain events}, in
     *        analysis order
     * @param failedMethods the number of methods whose bytecode couldn't be interpreted
     * @param unknownOriginReads the field reads on objects of unknown origin, which give nothing
     * @param closure all methods interpreted with the candidates, e.g. the static initializer
     *        creating the objects whose fields they read: where values stored into fields are chosen
     * @param installs the methods installing a security provider, {@code internal/Owner.name+descriptor}
     *        -> whether one of their installs inserts, rather than appends
     */
    public record CandidateMethods(List<Analyzer.MethodResult> methods, int failedMethods, int unknownOriginReads,
            List<Analyzer.MethodResult> closure, Map<String, Boolean> installs) {

        /**
         * Candidates in a JAR installing no provider.
         *
         * @param methods the methods that may contain events
         * @param failedMethods the methods that couldn't be interpreted
         * @param unknownOriginReads the field reads on objects of unknown origin
         * @param closure all methods interpreted with the candidates
         */
        public CandidateMethods(List<Analyzer.MethodResult> methods, int failedMethods, int unknownOriginReads,
                List<Analyzer.MethodResult> closure) {
            this(methods, failedMethods, unknownOriginReads, closure, Map.of());
        }
    }

    /**
     * Records a JAR's classes in the class table and, optionally, its methods' calls in the call
     * graph, read from the class files without interpreting them. The class table must hold every
     * JAR's classes before any JAR is {@linkplain #prepare prepared}, since spec matching
     * resolves supertypes through it.
     *
     * @param jar the JAR
     * @param artifact the JAR's artifact
     * @param jarCache the shared JAR cache
     * @param hierarchy the class table to fill
     * @param callGraph the call graph to fill, or {@code null}
     */
    public void read(Path jar, ArtifactCoordinates artifact, JarCache jarCache, Hierarchy hierarchy, CallGraph callGraph) {
        read(jar, artifact, jarCache, hierarchy, callGraph, Set.of(), false);
    }

    /**
     * Records a JAR's classes in the class table and its methods' calls in the call graph, and
     * returns what it declares that entry points and instantiation need.
     *
     * @param jar the JAR
     * @param artifact the JAR's artifact
     * @param jarCache the shared JAR cache
     * @param hierarchy the class table to fill
     * @param callGraph the call graph to fill, or {@code null}
     * @param annotationTypes the annotation types of interest, binary names
     * @param allMethods whether to declare every class and method, as for an artifact of the
     *        application, searched for entry points; otherwise only those with an annotation of
     *        interest
     * @return the declarations
     */
    public ArtifactDeclarations read(Path jar, ArtifactCoordinates artifact, JarCache jarCache, Hierarchy hierarchy,
            CallGraph callGraph, Set<String> annotationTypes, boolean allMethods) {
        return read(jar, artifact, jarCache, hierarchy, callGraph, annotationTypes, allMethods, null);
    }

    /**
     * Records a JAR's classes and calls as {@link #read(Path, ArtifactCoordinates, JarCache, Hierarchy,
     * CallGraph, Set, boolean)} does, with the classes they reference that are missing.
     *
     * @param known whether a class exists, e.g. is in an analyzed artifact or the JDK; {@code null}
     *        to leave missing references out
     * @return the declarations, with the missing references
     */
    public ArtifactDeclarations read(Path jar, ArtifactCoordinates artifact, JarCache jarCache, Hierarchy hierarchy,
            CallGraph callGraph, Set<String> annotationTypes, boolean allMethods, Predicate<String> known) {
        final String locationPrefix = artifact.path();
        final JarModels models = JarModels.of(jar, jarCache);
        // read before anything is recorded: a JAR with code that can't be read must not be in the class table
        final List<MethodFacts> facts = callGraph == null ? null : models.graphFacts();
        hierarchy.add(locationPrefix, models.classInfos());
        if (facts != null) {
            callGraph.addMethods(locationPrefix, facts);
        }
        final Map<String, Set<String>> missing = known == null ? Map.of() : models.missingReferences(known);
        if (annotationTypes.isEmpty() && !allMethods) {
            return ArtifactDeclarations.NONE.withMissingReferences(missing);
        }
        return new ArtifactDeclarations(models.declarations(annotationTypes::contains, allMethods), jarCache.services(jar),
                jarCache.mainClass(jar), missing);
    }

    /**
     * Finds a JAR's candidate methods, those calling a specified API, and interprets them with the
     * methods their values depend on ({@link Analyzer#closure}), for {@linkplain #scan(Path,
     * ArtifactCoordinates, Types, JarCache, CallResolver, CandidateMethods) scanning} the JAR
     * without interpreting the rest of it. The candidates are found from the instructions and
     * kept if their interpretation confirms them, so they are those interpreting the whole JAR
     * would give.
     *
     * @param jar the JAR
     * @param types the class hierarchy as the JAR sees it, for matching specs
     * @param jarCache the shared JAR cache
     * @return the candidate methods, interpreted
     */
    public CandidateMethods prepare(Path jar, Types types, JarCache jarCache) {
        return prepare(jar, types, jarCache, ExternalReturns.NONE);
    }

    /**
     * Finds a JAR's candidate methods as {@link #prepare(Path, Types, JarCache)} does, with what
     * methods of other analyzed artifacts called exactly return.
     *
     * @param jar the JAR
     * @param types the class hierarchy as the JAR sees it, for matching specs
     * @param jarCache the shared JAR cache
     * @param returns what methods of other artifacts return, e.g. {@link CallResolver#returns}
     * @return the candidate methods, interpreted
     */
    public CandidateMethods prepare(Path jar, Types types, JarCache jarCache, ExternalReturns returns) {
        final Analyzer analyzer = new Analyzer();
        analyzer.addJar(jar, jarCache);
        analyzer.externalReturns(returns);
        final CryptoDetector screen = new CryptoDetector(matcher, types, null, Flow.of(null));
        analyzer.recordOrderOf(screen::mayDetect);
        // one walk over the instructions for the candidates and the provider installs
        final Map<Calls, Set<String>> calling = analyzer.methodsCalling(Map.of(Calls.SPECIFIED, screen::mayDetect,
                Calls.APPEND, ProviderInstall::isAppend, Calls.INSERT, ProviderInstall::isInsert));
        final Set<String> found = calling.getOrDefault(Calls.SPECIFIED, Set.of());
        final Set<String> interpreted = analyzer.closure(found);
        final List<Analyzer.MethodResult> closure = analyzer.analyze(interpreted);
        if (!analyzer.converged()) {
            log.warnf("%s: interpretation cap reached for %d methods; affected values may depend on analysis order",
                    jar.getFileName(), analyzer.cappedMethods());
        }
        analyzer.releaseFixpoint();
        final List<Analyzer.MethodResult> methods = closure.stream()
                .filter(m -> found.contains(m.method()) && screen.mayDetect(m))
                .toList();
        return new CandidateMethods(methods, analyzer.failedMethods, analyzer.unknownOriginReads().size(), closure,
                installs(calling));
    }

    /** What {@link #prepare} looks for in the instructions. */
    private enum Calls {
        /** A call of a specified API. */
        SPECIFIED,
        /** {@code Security.addProvider}. */
        APPEND,
        /** {@code Security.insertProviderAt}. */
        INSERT
    }

    /** The methods installing a security provider, from the instructions: whether each inserts. */
    private static Map<String, Boolean> installs(Analyzer analyzer) {
        return installs(analyzer.methodsCalling(Map.of(Calls.APPEND, ProviderInstall::isAppend, Calls.INSERT,
                ProviderInstall::isInsert)));
    }

    private static Map<String, Boolean> installs(Map<Calls, Set<String>> calling) {
        final Map<String, Boolean> result = new TreeMap<>();
        calling.getOrDefault(Calls.APPEND, Set.of()).forEach(m -> result.put(m, false));
        calling.getOrDefault(Calls.INSERT, Set.of()).forEach(m -> result.put(m, true));
        return result;
    }

    /**
     * Scans a JAR, analyzing its bytecode.
     *
     * @param jar the JAR to scan
     * @param artifact the JAR's artifact, which the occurrences in it are located in
     * @param classpath JARs to resolve the scanned classes' supertypes from, for matching rules
     *        against subtypes; JDK classes are always resolved
     * @param jarCache the shared JAR cache
     * @param callIndex resolves values passed in from callers, possibly in other JARs; {@code
     *     null} to resolve values within methods only. Values resolved at a caller are located at
     *        the caller's call site, so the inventory may hold occurrences in other artifacts.
     * @return what scanning the JAR amounted to, and the assets found
     */
    public ArtifactScan scan(Path jar, ArtifactCoordinates artifact, List<Path> classpath, JarCache jarCache,
            CallResolver callIndex) {
        final Analyzer analyzer = new Analyzer();
        analyzer.addJar(jar, jarCache);
        final Types types = types(jar, classpath, jarCache);
        analyzer.recordOrderOf(cs -> !matcher.match(cs, types).isEmpty());
        final List<Analyzer.MethodResult> methods = analyzer.analyze();
        if (!analyzer.converged()) {
            log.warnf("%s: interpretation cap reached for %d methods; affected values may depend on analysis order",
                    artifact, analyzer.cappedMethods());
        }
        analyzer.releaseFixpoint();
        return detect(jar, artifact, types, jarCache, callIndex,
                new CandidateMethods(methods, analyzer.failedMethods, analyzer.unknownOriginReads().size(), methods,
                        installs(analyzer)),
                RegistryNames.NONE);
    }

    /**
     * Scans a JAR from its candidate methods, without analyzing it again.
     *
     * @param jar the JAR to scan
     * @param artifact the JAR's artifact
     * @param classpath JARs to resolve the scanned classes' supertypes from
     * @param jarCache the shared JAR cache
     * @param callIndex resolves values passed in from callers, or {@code null}
     * @param candidates the JAR's candidate methods, e.g. from {@link #prepare}
     * @return what scanning the JAR amounted to, and the assets found
     * @see #scan(Path, ArtifactCoordinates, List, JarCache, CallResolver)
     */
    public ArtifactScan scan(Path jar, ArtifactCoordinates artifact, List<Path> classpath, JarCache jarCache,
            CallResolver callIndex, CandidateMethods candidates) {
        return detect(jar, artifact, types(jar, classpath, jarCache), jarCache, callIndex, candidates, RegistryNames.NONE);
    }

    /**
     * Scans a JAR, with supertypes from the class table.
     *
     * @param jar the JAR to scan
     * @param artifact the JAR's artifact
     * @param types the class hierarchy as the JAR sees it
     * @param jarCache the shared JAR cache
     * @param callIndex resolves values passed in from callers, or {@code null}
     * @param candidates the JAR's candidate methods from {@link #prepare}, or {@code null} to
     *        prepare them
     * @return what scanning the JAR amounted to, and the assets found
     */
    public ArtifactScan scan(Path jar, ArtifactCoordinates artifact, Types types, JarCache jarCache, CallResolver callIndex,
            CandidateMethods candidates) {
        return scan(jar, artifact, types, jarCache, callIndex, candidates, RegistryNames.NONE);
    }

    /**
     * Scans a JAR, with supertypes from the class table, and names translated with the specs'
     * registries as read from the analyzed artifacts.
     *
     * @param jar the JAR to scan
     * @param artifact the JAR's artifact
     * @param types the class hierarchy as the JAR sees it
     * @param jarCache the shared JAR cache
     * @param callIndex resolves values passed in from callers, or {@code null}
     * @param candidates the JAR's candidate methods from {@link #prepare}, or {@code null}
     * @param registries the registries' names as the JAR sees the analyzed classes
     * @return what scanning the JAR amounted to, and the assets found
     */
    public ArtifactScan scan(Path jar, ArtifactCoordinates artifact, Types types, JarCache jarCache, CallResolver callIndex,
            CandidateMethods candidates, RegistryNames registries) {
        final CandidateMethods c = candidates != null ? candidates
                : prepare(jar, types, jarCache, callIndex == null || artifact == null ? ExternalReturns.NONE
                        : callIndex.returns(artifact.path()));
        return detect(jar, artifact, types, jarCache, callIndex, c, registries);
    }

    /**
     * The registries the specs read names from.
     *
     * @return the registries, by table name
     */
    public Map<String, CryptoApiSpecs.Registry> registries() {
        return matcher.registries();
    }

    private ArtifactScan detect(Path jar, ArtifactCoordinates artifact, Types types, JarCache jarCache,
            CallResolver callIndex, CandidateMethods candidates, RegistryNames registries) {
        final List<Analyzer.MethodResult> methods = candidates.methods();
        final CryptoAssetModeler modeler = modelers.get();
        final CryptoDetector detector = new CryptoDetector(matcher, types, artifact,
                Flow.of(callIndex, candidates.closure(), artifact, artifact == null ? "" : artifact.path() + "/"), registries,
                modeler::understood);
        final CryptoInventory.Builder inventory = CryptoInventory.builder();
        final AssetCollector output = new AssetCollector(inventory);
        // a provision where the occurrence's class implements crypto, as the JAR sees the classes,
        // or where it calls a crypto API of its own artifact, e.g. a library composing its own
        // primitives; a use otherwise, also where a caller passes a value to a method of its own
        // artifact that calls the API
        final Map<String, Boolean> implementing = new HashMap<>();
        final Set<String> ownClasses = jarCache.classNames(jar);
        final Function<CodeLocation, AssetOccurrence.Role> roles = l -> {
            final boolean implementsCrypto = implementing.computeIfAbsent(l.method().className(),
                    c -> types.supertypeNames(c.replace('.', '/')).stream().anyMatch(implementationTypes::contains));
            return implementsCrypto || ownCryptoApi(l, artifact, ownClasses, types)
                    ? AssetOccurrence.Role.PROVISION
                    : AssetOccurrence.Role.USE;
        };
        int findings = 0;
        // all methods at once, so that crypto objects are followed between them
        final Map<CodeLocation, String> served = new HashMap<>();
        final Set<CodeLocation> unconditional = new HashSet<>();
        // objects returned to callers in other JARs are followed there, where the resolver knows calls
        final MethodSource source = callIndex != null && artifact != null
                ? new JarMethods(methods, types, artifact.path(), callIndex::callsReaching,
                        a -> Types.of(callIndex.view(a)))
                : MethodSource.of(methods, types);
        for (Finding f : detector.detect(source)) {
            final Optional<ModeledFinding> modeled = modeler.model(f.detection(), f.fromChoice());
            if (modeled.isPresent()) {
                final ModeledFinding m = modeled.get();
                output.add(m, roles);
                findings++;
                // a value only the JDK's callback on a registered class reads: reported where a
                // reached use resolves to that class
                for (CodeLocation l : m.locations()) {
                    if (f.servedClass() == null) {
                        unconditional.add(l);
                    } else {
                        served.putIfAbsent(l, f.servedClass());
                    }
                }
            }
        }
        served.keySet().removeAll(unconditional);
        final List<ProviderInstall> installs = new ArrayList<>();
        candidates.installs().forEach((m, inserts) -> installs.add(new ProviderInstall(inserts, new CodeLocation(artifact, "",
                ProviderInstall.method(m), 0, ProviderInstall.method(ProviderInstall.SECURITY + "."
                        + (inserts ? "insertProviderAt(Ljava/security/Provider;I)I"
                                : "addProvider(Ljava/security/Provider;)I"))))));
        return new ArtifactScan(new ArtifactAnalysis(artifact, ArtifactAnalysis.Outcome.ANALYZED,
                jarCache.classNames(jar).size(), findings, candidates.failedMethods(), null), inventory.build().assets(),
                candidates.unknownOriginReads(), detector.uses(), served, installs);
    }

    /** Whether the call at a location is to a specified crypto API declared in the location's own artifact. */
    private boolean ownCryptoApi(CodeLocation l, ArtifactCoordinates scanned, Set<String> scannedClasses, Types types) {
        final MethodId m = l.invokedMethod();
        final String invoked = m.className().replace('.', '/');
        final boolean own = l.artifact() == null || l.artifact().equals(scanned)
                ? scannedClasses.contains(invoked)
                : types.inArtifact(l.artifact().path(), invoked);
        if (!own) {
            return false;
        }
        final CallSite call = new CallSite(-1, "", "", invoked, m.name(), m.descriptor(), false, 0,
                MethodTypeDesc.ofDescriptor(m.descriptor()).parameterCount());
        return !matcher.match(call, types).isEmpty();
    }

    /**
     * The class hierarchy for matching specs: the JAR, then its classpath, then the JDK, and
     * nothing of the tool's own classpath.
     */
    private static Types types(Path jar, List<Path> classpath, JarCache jarCache) {
        final List<Path> lookup = new ArrayList<>(classpath.size() + 1);
        lookup.add(jar);
        lookup.addAll(classpath);
        return Types.jdk(jarCache, lookup);
    }
}
