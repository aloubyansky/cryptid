package io.github.aloubyansky.cryptid.scan;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.atomic.LongAdder;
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
import io.github.aloubyansky.cryptid.bytecode.CallResolver;
import io.github.aloubyansky.cryptid.bytecode.CallSite;
import io.github.aloubyansky.cryptid.bytecode.Flow;
import io.github.aloubyansky.cryptid.bytecode.JarMethods;
import io.github.aloubyansky.cryptid.detection.CryptoDetector;
import io.github.aloubyansky.cryptid.detection.Finding;
import io.github.aloubyansky.cryptid.jca.ProviderInstall;
import io.github.aloubyansky.cryptid.model.AlgorithmCatalog;
import io.github.aloubyansky.cryptid.model.CryptoAssetModeler;
import io.github.aloubyansky.cryptid.model.StatedAssets;
import io.github.aloubyansky.cryptid.model.TranslatedAlgorithms;
import io.github.aloubyansky.cryptid.program.CalledMethod;
import io.github.aloubyansky.cryptid.program.Hierarchy;
import io.github.aloubyansky.cryptid.program.Program;
import io.github.aloubyansky.cryptid.program.Types;
import io.github.aloubyansky.cryptid.spec.CryptoApiMatcher;
import io.github.aloubyansky.cryptid.spec.RegistryNames;
import io.github.aloubyansky.cryptid.spec.Specs;

/**
 * Detects cryptographic assets in the artifacts of a program by analyzing their bytecode with the
 * crypto API specs, models them with sonar-cryptography's translation, and returns them as an {@link
 * ArtifactScan}. No source code and no SonarSource analyzer is involved.
 *
 * <p>
 * Values passed between artifacts are resolved with a {@link CallResolver} over the program the
 * JARs were read into, such as {@code DemandCallIndex}.
 *
 * <p>
 * Thread-safe: specs are immutable and shared, and each thread uses its own translation
 * pipeline, so several JARs can be read or scanned concurrently.
 */
public final class BytecodeScanner {

    private static final Logger log = Logger.getLogger(BytecodeScanner.class);

    /** The program scanned, how values passed in from callers are resolved, and registries' names as an artifact sees them. */
    private final Program program;
    private final CallResolver values;
    private final Function<Hierarchy.View, RegistryNames> names;
    private final CryptoApiMatcher matcher;
    /** Binary names of the types crypto is implemented through: occurrences in their subtypes are provisions. */
    private final Set<String> implementationTypes;
    private final ThreadLocal<CryptoAssetModeler> modelers = ThreadLocal.withInitial(() -> {
        try {
            return new CryptoAssetModeler();
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException("Failed to load sonar-cryptography's Java translators", e);
        }
    });

    private final LongAdder rejectedNames = new LongAdder();
    private final LongAdder limitedFindings = new LongAdder();
    private final LongAdder unpairedFindings = new LongAdder();

    /**
     * What the scans so far left out of the assets, to be logged: what more precision would give.
     *
     * @param rejectedNames the names dropped as their API would reject them
     * @param limitedFindings the findings with an object of more alternatives than are stated
     * @param unpairedFindings the findings with key sizes left out, as which algorithm each is of isn't known
     */
    public record LeftOut(long rejectedNames, long limitedFindings, long unpairedFindings) {
    }

    /**
     * What the scans so far left out.
     *
     * @return the counts
     */
    public LeftOut leftOut() {
        return new LeftOut(rejectedNames.sum(), limitedFindings.sum(), unpairedFindings.sum());
    }

    /**
     * Creates a scanner of a program's artifacts.
     *
     * @param specs the specs, shared by all threads
     * @param program the program, open for as long as artifacts are scanned
     * @param values interprets the artifacts' methods, and resolves values passed in from
     *        callers, possibly in other artifacts. Values
     *        resolved at a caller are located at the caller's call site, so a scan may hold
     *        occurrences in other artifacts.
     * @param names the names of the specs' registries and of JCA services, by how an artifact sees
     *        the classes
     */
    public BytecodeScanner(Specs specs, Program program, CallResolver values, Function<Hierarchy.View, RegistryNames> names) {
        this.program = program;
        this.values = values;
        this.names = names;
        this.matcher = specs.cryptoApis();
        this.implementationTypes = specs.implementationTypes();
    }

    /**
     * The calls whose order in their method detection asks for ({@link CallSite#ordered}): those of
     * the specified APIs, for the resolver of callers' values, which interprets the methods.
     *
     * @param specs the specs
     * @return for an artifact, whether a call is of a specified API as the artifact sees the
     *         classes; for one thread at a time
     */
    public static Function<Program.Artifact, Predicate<CallSite>> orderOf(Specs specs) {
        // types of its own: the artifact's are used by the thread scanning it meanwhile
        return a -> screen(specs.cryptoApis(), Types.of(a.view()))::mayDetect;
    }

    /** A detector only telling the calls of specified APIs. */
    private static CryptoDetector screen(CryptoApiMatcher matcher, Types types) {
        return new CryptoDetector(matcher, types, null, Flow.of(null));
    }

    /**
     * Starts scanning an artifact of the program.
     *
     * @param artifact the artifact
     * @return the scan, to {@link Scanning#proceed} with
     */
    public Scanning start(Program.Artifact artifact) {
        return new Scanning(artifact);
    }

    /**
     * A scan under way: the artifact's candidate methods interpreted, with the methods their values
     * depend on, then what each call in them gives. Either may need methods not interpreted yet;
     * what is known is kept, and only the rest asked again. For one thread at a time.
     */
    public final class Scanning {
        private final Program.Artifact artifact;
        /** The methods with calls of interest, found first. */
        private Map<Calls, Set<String>> calling;
        /** The candidates and the detection in them, once they're interpreted. */
        private CandidateMethods candidates;
        private CryptoDetector.Detection detection;

        private Scanning(Program.Artifact artifact) {
            this.artifact = artifact;
        }

        /**
         * The artifact scanned.
         *
         * @return the artifact
         */
        public Program.Artifact artifact() {
            return artifact;
        }

        /**
         * Goes on as far as the methods interpreted so far allow.
         *
         * @return what scanning amounted to and the assets found, or empty if methods it needs are to
         *         be interpreted first
         */
        public Optional<ArtifactScan> proceed() {
            if (candidates == null) {
                if (calling == null) {
                    calling = calling(artifact);
                }
                candidates = values.ask(() -> candidates(artifact, calling)).orElse(null);
                if (candidates == null) {
                    return Optional.empty();
                }
                detection = detection(artifact, candidates);
            }
            return detection.proceed(values) ? Optional.of(state(artifact, candidates, detection)) : Optional.empty();
        }
    }

    /**
     * The methods of a JAR that may contain crypto events: those calling a specified API, with
     * their call sites from the final round of the field fixpoint. Findings are in these methods
     * only, their objects followed through all those interpreted.
     *
     * @param methods the methods that {@link CryptoDetector#mayDetect may contain events}, in
     *        analysis order
     * @param failedMethods the number of methods whose bytecode couldn't be interpreted
     * @param unknownOriginReads the field reads on objects of unknown origin, which give nothing
     * @param closure all methods interpreted with the candidates, e.g. the static initializer
     *        creating the objects whose fields they read: where values stored into fields are chosen,
     *        and the helpers objects are passed through
     * @param installs the methods installing a security provider, {@code internal/Owner.name+descriptor}
     *        -> whether one of their installs inserts, rather than appends
     */
    record CandidateMethods(List<Analyzer.MethodResult> methods, int failedMethods, int unknownOriginReads,
            List<Analyzer.MethodResult> closure, Map<String, Boolean> installs) {
    }

    /**
     * Finds the methods of an artifact calling what a scan looks for, from the instructions.
     *
     * @param artifact the artifact
     * @return the methods, by what they call
     */
    Map<Calls, Set<String>> calling(Program.Artifact artifact) {
        // one walk for the candidates and the provider installs
        return values.methodsCalling(artifact.path(),
                Map.of(Calls.SPECIFIED, screen(matcher, artifact.types())::mayDetect,
                        Calls.APPEND, ProviderInstall::isAppend, Calls.INSERT, ProviderInstall::isInsert));
    }

    /**
     * An artifact's candidate methods, those calling a specified API, interpreted with the methods
     * their values depend on ({@link Analyzer#closure}) and what methods of other artifacts called
     * exactly return, without interpreting the rest of it. The candidates are found from the
     * instructions and kept if their interpretation confirms them, so they are those interpreting
     * the whole JAR would give.
     *
     * @param artifact the artifact
     * @param calling what {@link #calling} found
     * @return the candidate methods, interpreted; to be {@link CallResolver#ask asked} for
     */
    CandidateMethods candidates(Program.Artifact artifact, Map<Calls, Set<String>> calling) {
        final CryptoDetector screen = screen(matcher, artifact.types());
        final Set<String> found = calling.getOrDefault(Calls.SPECIFIED, Set.of());
        final CallResolver.Closure closure = values.closure(artifact.path(), found);
        final List<Analyzer.MethodResult> methods = closure.methods().stream()
                .filter(m -> found.contains(m.method()) && screen.mayDetect(m))
                .toList();
        return new CandidateMethods(methods, closure.failedMethods(), closure.unknownOriginReads(), closure.methods(),
                installs(calling));
    }

    /** What {@link #calling} looks for in the instructions. */
    enum Calls {
        /** A call of a specified API. */
        SPECIFIED,
        /** {@code Security.addProvider}. */
        APPEND,
        /** {@code Security.insertProviderAt}. */
        INSERT
    }

    /** The methods installing a security provider: whether each inserts. */
    private static Map<String, Boolean> installs(Map<Calls, Set<String>> calling) {
        final Map<String, Boolean> result = new TreeMap<>();
        calling.getOrDefault(Calls.APPEND, Set.of()).forEach(m -> result.put(m, false));
        calling.getOrDefault(Calls.INSERT, Set.of()).forEach(m -> result.put(m, true));
        return result;
    }

    private CryptoDetector.Detection detection(Program.Artifact scanned, CandidateMethods candidates) {
        final ArtifactCoordinates artifact = scanned.coordinates();
        final Types types = scanned.types();
        // the asking thread's modeler: a scan may go on in another than it was started in
        final CryptoDetector detector = new CryptoDetector(matcher, types, artifact,
                Flow.of(values, candidates.closure(), artifact, artifact.path() + "/"), names.apply(scanned.view()),
                (spec, value) -> modelers.get().understood(spec, value));
        // all methods at once, so that crypto objects are followed between them
        // all methods interpreted, not the candidates alone: an object is lost at a helper passing it
        // on that calls no specified API itself, and with it what is called on the object further
        // down, e.g. the key size given to a generator. Objects returned to callers in other JARs
        // are followed there
        return detector.detect(new JarMethods(candidates.methods(), candidates.closure(), types, artifact.path(),
                values::callsReaching, values::open, a -> Types.of(values.view(a))));
    }

    /** States the findings of a detection as assets. */
    private ArtifactScan state(Program.Artifact scanned, CandidateMethods candidates, CryptoDetector.Detection detection) {
        final ArtifactCoordinates artifact = scanned.coordinates();
        final Types types = scanned.types();
        final CryptoInventory.Builder inventory = CryptoInventory.builder();
        final AssetCollector output = new AssetCollector(inventory);
        // a provision where the occurrence's class implements crypto, as the JAR sees the classes,
        // or where it calls a crypto API of its own artifact, e.g. a library composing its own
        // primitives; a use otherwise, also where a caller passes a value to a method of its own
        // artifact that calls the API
        final Map<String, Boolean> implementing = new HashMap<>();
        final Set<String> ownClasses = program.jars().classNames(scanned.jar());
        final Function<CodeLocation, AssetOccurrence.Role> roles = l -> {
            final boolean implementsCrypto = implementing.computeIfAbsent(l.method().className(),
                    c -> types.supertypeNames(c.replace('.', '/')).stream().anyMatch(implementationTypes::contains));
            return implementsCrypto || ownCryptoApi(l, artifact, ownClasses, types)
                    ? AssetOccurrence.Role.PROVISION
                    : AssetOccurrence.Role.USE;
        };
        int findings = 0;
        final AlgorithmCatalog catalog = new TranslatedAlgorithms(modelers.get(), names.apply(scanned.view()));
        for (Finding f : detection.findings()) {
            final StatedAssets stated = StatedAssets.of(f, catalog);
            rejectedNames.add(stated.rejected().size());
            limitedFindings.add(stated.limited() ? 1 : 0);
            unpairedFindings.add(stated.unpaired() ? 1 : 0);
            if (stated.assets().isEmpty()) {
                continue;
            }
            output.add(stated, roles);
            findings++;
        }
        final List<ProviderInstall> installs = new ArrayList<>();
        candidates.installs().forEach((m, inserts) -> installs.add(new ProviderInstall(inserts, new CodeLocation(artifact, "",
                ProviderInstall.method(m), 0, ProviderInstall.method(ProviderInstall.SECURITY + "."
                        + (inserts ? "insertProviderAt(Ljava/security/Provider;I)I"
                                : "addProvider(Ljava/security/Provider;)I"))))));
        return new ArtifactScan(new ArtifactAnalysis(artifact, ArtifactAnalysis.Outcome.ANALYZED,
                ownClasses.size(), findings, candidates.failedMethods(), null), inventory.build().assets(),
                candidates.unknownOriginReads(), detection.uses(), output.served(), installs);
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
        final CalledMethod call = new CalledMethod.Named(invoked, m.name(), m.descriptor(), false);
        return !matcher.match(call, types).isEmpty();
    }
}
