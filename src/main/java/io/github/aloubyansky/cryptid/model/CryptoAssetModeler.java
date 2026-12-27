package io.github.aloubyansky.cryptid.model;

import java.lang.reflect.Field;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import com.ibm.engine.model.IValue;
import com.ibm.engine.model.context.DetectionContext;
import com.ibm.engine.model.context.DigestContext;
import com.ibm.engine.model.context.IDetectionContext;
import com.ibm.engine.model.context.ISupportKind;
import com.ibm.engine.model.context.KeyAgreementContext;
import com.ibm.engine.model.context.MacContext;
import com.ibm.engine.model.context.PRNGContext;
import com.ibm.engine.model.context.SecretKeyContext;
import com.ibm.engine.model.context.SignatureContext;
import com.ibm.engine.rule.IBundle;
import com.ibm.enricher.Enricher;
import com.ibm.mapper.IContextTranslation;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.AuthenticatedEncryption;
import com.ibm.mapper.model.BlockCipher;
import com.ibm.mapper.model.BlockSize;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.IPrimitive;
import com.ibm.mapper.model.KeyAgreement;
import com.ibm.mapper.model.KeyDerivationFunction;
import com.ibm.mapper.model.KeyEncapsulationMechanism;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.KeyWrap;
import com.ibm.mapper.model.Mac;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.NodeOrigin;
import com.ibm.mapper.model.PasswordBasedEncryption;
import com.ibm.mapper.model.PseudorandomNumberGenerator;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.StreamCipher;
import com.ibm.mapper.model.Unknown;
import com.ibm.mapper.reorganizer.IReorganizerRule;
import com.ibm.mapper.reorganizer.Reorganizer;
import com.ibm.mapper.utils.DetectionLocation;

import io.github.aloubyansky.cryptid.CodeLocation;
import io.github.aloubyansky.cryptid.OccurrenceMarks;
import io.github.aloubyansky.cryptid.detection.CryptoEvent;
import io.github.aloubyansky.cryptid.detection.Detection;
import io.github.aloubyansky.cryptid.detection.DetectionSite;

/**
 * Models a finding's {@link Detection} tree as crypto assets, with sonar-cryptography's Java
 * knowledge: the context translators turn actions and values into model nodes, {@link
 * AssetAssembler} assembles them into asset trees, the Java reorganizer rules normalize them, and
 * the enricher adds what follows from them (OIDs, functions, and default sizes, which are taken
 * out again: see {@link #withoutAssumedSizes}). The result is a
 * forest of asset trees, which {@code CBOMOutputFile} writes as CycloneDX components and the links
 * between them.
 *
 * <p>
 * The context translators and reorganizer rules declare sonar-java's {@code Tree} as a generic
 * type argument only, so they work with {@link DetectionSite} at runtime. They are accessed reflectively,
 * because compiling against their signatures would need sonar-java's classes. Every class name is
 * a string constant at its {@code Class.forName} call, which Quarkus jar tree-shaking follows.
 */
public final class CryptoAssetModeler {

    private static final String CONTEXTS = "com.ibm.plugin.translation.translator.contexts.";

    private final Map<String, IContextTranslation<DetectionSite>> translators = new HashMap<>();
    private final List<IReorganizerRule> reorganizerRules;
    /** Code locations by {@link #locationKey}, while {@link #toNodes} runs. */
    private Map<String, CodeLocation> locations;
    /** Marks by detection location, the object, while {@link #toNodes} runs. */
    private Map<DetectionLocation, OccurrenceMarks> marks;

    /**
     * Loads sonar-cryptography's Java context translators and reorganizer rules. A modeler isn't
     * thread-safe; use one per thread.
     *
     * @throws ReflectiveOperationException if a translator or the reorganizer rules can't be loaded
     */
    @SuppressWarnings("unchecked")
    public CryptoAssetModeler() throws ReflectiveOperationException {
        // context type -> translator, in the order of JavaTranslator; class names are compile-time
        // constants so that jar tree-shaking traces them
        final Map<String, Class<?>> classes = Map.ofEntries(
                Map.entry("CipherContext", Class.forName(CONTEXTS + "JavaCipherContextTranslator")),
                Map.entry("SecretKeyContext", Class.forName(CONTEXTS + "JavaSecretKeyContextTranslator")),
                Map.entry("KeyContext", Class.forName(CONTEXTS + "JavaKeyContextTranslator")),
                Map.entry("PublicKeyContext", Class.forName(CONTEXTS + "JavaKeyContextTranslator")),
                Map.entry("PrivateKeyContext", Class.forName(CONTEXTS + "JavaKeyContextTranslator")),
                Map.entry("KeyAgreementContext", Class.forName(CONTEXTS + "JavaKeyAgreementContextTranslator")),
                Map.entry("PRNGContext", Class.forName(CONTEXTS + "JavaPRNGContextTranslator")),
                Map.entry("DigestContext", Class.forName(CONTEXTS + "JavaDigestContextTranslator")),
                Map.entry("SignatureContext", Class.forName(CONTEXTS + "JavaSignatureContextTranslator")),
                Map.entry("MacContext", Class.forName(CONTEXTS + "JavaMacContextTranslator")),
                Map.entry("AlgorithmParameterContext", Class.forName(CONTEXTS + "JavaAlgorithmParameterContextTranslator")),
                Map.entry("ProtocolContext", Class.forName(CONTEXTS + "JavaProtocolContextTranslator")));
        for (Map.Entry<String, Class<?>> e : classes.entrySet()) {
            translators.put(e.getKey(),
                    (IContextTranslation<DetectionSite>) e.getValue().getDeclaredConstructor().newInstance());
        }
        reorganizerRules = (List<IReorganizerRule>) Class.forName(
                "com.ibm.plugin.translation.reorganizer.JavaReorganizerRules").getMethod("rules").invoke(null);
    }

    /**
     * Models an event tree into a {@link ModeledFinding}, dropping empty models and choice
     * variants that don't fit the API creating them.
     *
     * @param root the root event
     * @param fromChoice whether this finding is one variant of a multi-valued argument or caller
     * @return the modeled finding, or empty if nothing fits
     */
    public Optional<ModeledFinding> model(Detection root, boolean fromChoice) {
        final Map<String, CodeLocation> locs = new HashMap<>();
        final Map<DetectionLocation, OccurrenceMarks> m = new IdentityHashMap<>();
        final List<INode> nodes = toNodes(root, locs, m);
        if (nodes.isEmpty() || (fromChoice && !fitsApi(root, nodes))) {
            return Optional.empty();
        }
        return Optional.of(ModeledFinding.of(nodes, m, locs));
    }

    /**
     * Models an event tree into sonar-cryptography's node forest: assembles, reorganizes and
     * enriches its nodes.
     *
     * @param root the root event
     * @return its crypto model nodes
     */
    public List<INode> toNodes(Detection root) {
        return toNodes(root, new HashMap<>(), null);
    }

    /**
     * Models an event tree into nodes, recording the code location and value marks behind each
     * detection location.
     */
    List<INode> toNodes(Detection root, Map<String, CodeLocation> locations,
            Map<DetectionLocation, OccurrenceMarks> marks) {
        this.locations = locations;
        this.marks = marks;
        try {
            // keys are typed last, from the finished key: the reorganizer's and enricher's rules are
            // written for the untyped key the translators make
            return AssetAssembler.withKeys(finish(new AssetAssembler(this::translate, this::locate).build(root)), root.keys());
        } finally {
            this.locations = null;
            this.marks = null;
        }
    }

    /**
     * The key of a detection location, as sonar-cryptography's output renders it in an
     * occurrence: its location, line and additional context, which is the called method.
     *
     * @param location the source file, prefixed with the artifact path
     * @param line the line
     * @param calledMethod the called method in sonar-java's signature format
     * @return the key
     */
    public static String locationKey(String location, int line, String calledMethod) {
        return location + "|" + line + "|" + calledMethod;
    }

    /**
     * Whether the model of an event is something its API can create: a {@code Signature}'s a
     * signature, a {@code Mac}'s a MAC, a {@code MessageDigest}'s a digest, a {@code KeyAgreement}'s
     * a key agreement, a {@code SecureRandom}'s a random generator. A model with a
     * primitive of another kind and none of the API's comes from a value the API would reject at
     * runtime, e.g. {@code Signature.getInstance("HmacSHA256")}, which a mapping method returning
     * the names of a whole algorithm family, or a field holding a registry's names, can give. A
     * secret key takes any name, but isn't for an asymmetric algorithm nor for a digest: a {@code
     * SecretKeySpec} modeled with a signature, public-key encryption, key agreement or KEM, or with
     * a digest of its own rather than one inside an HMAC, doesn't fit. Events of other APIs, whose
     * kinds vary, fit.
     *
     * @param root the event
     * @param nodes its model, from {@link #toNodes}
     * @return {@code false} if the model is of a primitive the API doesn't create
     */
    public static boolean fitsApi(Detection root, List<INode> nodes) {
        return fitsApi(CryptoContexts.context(root.context()), nodes);
    }

    /** Whether finished nodes are something an API of a context can create. */
    static boolean fitsApi(IDetectionContext context, List<INode> nodes) {
        if (context instanceof SecretKeyContext) {
            return nodes.stream().noneMatch(n -> hasKind(n, ASYMMETRIC) || isDigest(n));
        }
        final Class<? extends IPrimitive> api = CONTEXT_KINDS.get(context.type());
        if (api == null) {
            return true;
        }
        boolean foreign = false;
        for (INode node : nodes) {
            final Class<? extends INode> kind = node.getKind();
            if (api.isAssignableFrom(kind)) {
                return true;
            }
            foreign |= IPrimitive.class.isAssignableFrom(kind) && !Unknown.class.isAssignableFrom(kind);
        }
        return !foreign;
    }

    private static final List<Class<? extends INode>> ASYMMETRIC = List.of(Signature.class, PublicKeyEncryption.class,
            KeyAgreement.class, KeyEncapsulationMechanism.class);

    /** Whether a node is a digest, or has one below it with no other primitive between, e.g. a key's. */
    private static boolean isDigest(INode node) {
        final Class<? extends INode> kind = node.getKind();
        if (MessageDigest.class.isAssignableFrom(kind)) {
            return true;
        }
        if (IPrimitive.class.isAssignableFrom(kind)) {
            return false;
        }
        return node.getChildren().values().stream().anyMatch(CryptoAssetModeler::isDigest);
    }

    /** Whether a node or one below it is of one of the kinds. */
    private static boolean hasKind(INode node, List<Class<? extends INode>> kinds) {
        final Class<? extends INode> kind = node.getKind();
        if (kinds.stream().anyMatch(k -> k.isAssignableFrom(kind))) {
            return true;
        }
        return node.getChildren().values().stream().anyMatch(c -> hasKind(c, kinds));
    }

    /**
     * Reorganizes and enriches assembled nodes, as sonar-cryptography does after translation.
     *
     * @param nodes the assembled nodes
     * @return the final nodes; unmodifiable
     */
    List<INode> finish(List<INode> nodes) {
        final List<INode> reorganized = new Reorganizer(reorganizerRules).reorganize(nodes);
        final List<INode> enriched = List.copyOf(Enricher.enrich(reorganized));
        for (INode n : enriched) {
            withoutAssumedSizes(n);
        }
        return enriched;
    }

    /**
     * Removes the sizes of a node and its descendants that no code gave, so that the CBOM states
     * only sizes found: a key length the enricher adds where none was found, e.g. 128 for any JCA
     * AES, 2048 for RSA, whatever the API, though a cipher's size is its key's and a generator's
     * default its provider's; and a block size the model class fixes, e.g. AES's 128 or DESede's 64,
     * which the output would otherwise write as the {@code parameterSetIdentifier} of an algorithm
     * without a key length. A block size the code gives, e.g. Threefish-512's, stays. Run after
     * enriching, which reads neither: the OIDs it adds don't depend on them.
     *
     * @param node the node, changed in place
     */
    static void withoutAssumedSizes(INode node) {
        final Map<Class<? extends INode>, INode> children = node.getChildren();
        if (children.isEmpty()) {
            return;
        }
        final INode length = children.get(KeyLength.class);
        if (length != null && length.getOrigin() == NodeOrigin.ENRICHED) {
            node.removeChildOfType(KeyLength.class);
        }
        final INode block = children.get(BlockSize.class);
        if (block != null && block.getOrigin() == NodeOrigin.DEFAULT) {
            node.removeChildOfType(BlockSize.class);
        }
        for (INode child : children.values()) {
            withoutAssumedSizes(child);
        }
    }

    /**
     * Translates one action or value with the translator of its context.
     *
     * @param library the event's library
     * @param value the action or value
     * @param context the event's context
     * @param file the source file, prefixed with the artifact path
     * @return the node, or empty if the value doesn't translate
     */
    Optional<INode> translate(IBundle library, IValue<DetectionSite> value, IDetectionContext context, String file) {
        if (CryptoEvent.UNKNOWN_ALGORITHM.equals(value.asString())) {
            return Optional.of(new Algorithm("unknown", unknownKind(context), locate(library, value.getLocation(), file)));
        }
        final IContextTranslation<DetectionSite> t = translators.get(context.type().getSimpleName());
        if (t == null) {
            return Optional.empty();
        }
        return t.translate(library, value, context, locate(library, value.getLocation(), file)).map(n -> ofApi(n, context));
    }

    /**
     * The kind of what an API creates, by its context, where the context alone decides it: what
     * {@link #fitsApi} checks, {@link #ofApi} sets where the translators chose another of the
     * node's kinds, and {@link #unknownKind} gives an algorithm nothing is known about.
     */
    private static final Map<Class<?>, Class<? extends IPrimitive>> CONTEXT_KINDS = Map.of(
            SignatureContext.class, Signature.class,
            MacContext.class, Mac.class,
            DigestContext.class, MessageDigest.class,
            KeyAgreementContext.class, KeyAgreement.class,
            PRNGContext.class, PseudorandomNumberGenerator.class);

    /** The kinds of what an API creates, by its context's sub-kind, e.g. a Bouncy Castle engine's. */
    private static final Map<String, Class<? extends IPrimitive>> SUB_KINDS = Map.ofEntries(
            Map.entry("BLOCK_CIPHER", BlockCipher.class),
            Map.entry("BLOCK_CIPHER_ENGINE", BlockCipher.class),
            Map.entry("BUFFERED_BLOCK_CIPHER", BlockCipher.class),
            Map.entry("STREAM_CIPHER_ENGINE", StreamCipher.class),
            Map.entry("AEAD_BLOCK_CIPHER", AuthenticatedEncryption.class),
            Map.entry("AEAD_ENGINE", AuthenticatedEncryption.class),
            Map.entry("WRAP", KeyWrap.class),
            Map.entry("ASYMMETRIC_CIPHER_ENGINE", PublicKeyEncryption.class),
            Map.entry("PBE", PasswordBasedEncryption.class),
            Map.entry("KDF", KeyDerivationFunction.class),
            Map.entry("KEM", KeyEncapsulationMechanism.class));

    /**
     * The kind of an algorithm nothing is known about but the API creating it: the kind its context
     * gives, else its context's sub-kind's, else unknown, e.g. a {@code Cipher}'s, which may be a
     * block cipher, a stream cipher, authenticated or public-key encryption.
     */
    static Class<? extends IPrimitive> unknownKind(IDetectionContext context) {
        final Class<? extends IPrimitive> kind = CONTEXT_KINDS.get(context.type());
        if (kind != null) {
            return kind;
        }
        Object sub = context instanceof ISupportKind<?> k ? k.kind() : null;
        if (sub == null && context instanceof DetectionContext d) {
            sub = d.get("kind").orElse(null);
        }
        return sub == null ? Unknown.class : SUB_KINDS.getOrDefault(sub.toString(), Unknown.class);
    }

    /** {@code Algorithm.kind}, set on a node whose kind the API decides. */
    private static final Field KIND;

    static {
        try {
            KIND = Algorithm.class.getDeclaredField("kind");
            KIND.setAccessible(true);
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * A node as the API creating it makes it: of the kind the API's context gives, where the
     * node's class has that kind among others but the translators chose another, e.g. DH, which
     * is a key agreement, a signature and public-key encryption, and defaults to the last, from
     * {@code KeyAgreement.getInstance("DH")}. Only the kind changes: the node is the translators'
     * own, made for this value.
     */
    static INode ofApi(INode node, IDetectionContext context) {
        final Class<? extends IPrimitive> kind = CONTEXT_KINDS.get(context.type());
        // a kind of the API's already, e.g. a probabilistic signature scheme for a signature, stays
        if (kind == null || !(node instanceof Algorithm a) || kind.isAssignableFrom(a.getKind()) || !kind.isInstance(node)) {
            return node;
        }
        try {
            KIND.set(a, kind);
        } catch (IllegalAccessException e) {
            throw new IllegalStateException(e);
        }
        return node;
    }

    /**
     * Whether the translators read a value in an event's context and library: it translates to a
     * node of its own kind, not the generic {@code Algorithm} or {@code Unknown} the translators
     * fall back to for a name they don't know, e.g. {@code SHA256WITHRSASSA-PSS} is RSA-PSS with
     * SHA-256, and {@code SHA256withRSAandMGF1} is only a name.
     *
     * @param event the event the value would be added to
     * @param value the value
     * @return whether it translates to a specific node
     */
    public boolean understood(Detection event, CryptoEvent.Value value) {
        final IDetectionContext context = CryptoContexts.context(event.context());
        final IContextTranslation<DetectionSite> t = translators.get(context.type().getSimpleName());
        if (t == null) {
            return false;
        }
        final IBundle library = CryptoContexts.library(event.library());
        return ValueFactories.value(value)
                .flatMap(v -> t.translate(library, v, context, location(library, v.getLocation(), event.file())))
                .filter(n -> n.getClass() != Algorithm.class && !(n instanceof Unknown))
                .isPresent();
    }

    /** A detection location, recording its code location and its value's marks. */
    private DetectionLocation locate(IBundle library, DetectionSite loc, String file) {
        if (locations != null && loc.code() != null) {
            locations.putIfAbsent(locationKey(file, loc.line(), loc.signature()), loc.code());
        }
        final DetectionLocation l = location(library, loc, file);
        if (marks != null && !loc.marks().isEmpty()) {
            marks.put(l, loc.marks());
        }
        return l;
    }

    /**
     * Where a value is, as sonar-cryptography's model takes it.
     *
     * @param library the event's library
     * @param loc the value's call site
     * @param file the source file the node is located in, with the artifact path
     * @return the location, with the called method as keywords and no column
     */
    static DetectionLocation location(IBundle library, DetectionSite loc, String file) {
        return new DetectionLocation(file, loc.line(), 0, List.of(loc.signature(), loc.methodName()), library);
    }
}
