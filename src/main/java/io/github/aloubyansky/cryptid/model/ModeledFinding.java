package io.github.aloubyansky.cryptid.model;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.AuthenticatedEncryption;
import com.ibm.mapper.model.BlockCipher;
import com.ibm.mapper.model.BlockSize;
import com.ibm.mapper.model.CipherSuite;
import com.ibm.mapper.model.DigestSize;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.ExtendableOutputFunction;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.IPrimitive;
import com.ibm.mapper.model.IProperty;
import com.ibm.mapper.model.Identifier;
import com.ibm.mapper.model.InitializationVectorLength;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.KeyAgreement;
import com.ibm.mapper.model.KeyDerivationFunction;
import com.ibm.mapper.model.KeyEncapsulationMechanism;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.KeyWrap;
import com.ibm.mapper.model.Mac;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.Mode;
import com.ibm.mapper.model.NonceLength;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.Padding;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.PasswordBasedEncryption;
import com.ibm.mapper.model.PasswordBasedKeyDerivationFunction;
import com.ibm.mapper.model.PasswordLength;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.ProbabilisticSignatureScheme;
import com.ibm.mapper.model.Protocol;
import com.ibm.mapper.model.PseudorandomNumberGenerator;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.mapper.model.SaltLength;
import com.ibm.mapper.model.SecretKey;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.StreamCipher;
import com.ibm.mapper.model.TagLength;
import com.ibm.mapper.model.Unknown;
import com.ibm.mapper.model.Version;
import com.ibm.mapper.model.collections.CipherSuiteCollection;
import com.ibm.mapper.model.functionality.Decapsulate;
import com.ibm.mapper.model.functionality.Decrypt;
import com.ibm.mapper.model.functionality.Digest;
import com.ibm.mapper.model.functionality.Encapsulate;
import com.ibm.mapper.model.functionality.Encrypt;
import com.ibm.mapper.model.functionality.Functionality;
import com.ibm.mapper.model.functionality.Generate;
import com.ibm.mapper.model.functionality.KeyDerivation;
import com.ibm.mapper.model.functionality.KeyGeneration;
import com.ibm.mapper.model.functionality.Sign;
import com.ibm.mapper.model.functionality.Tag;
import com.ibm.mapper.model.functionality.Verify;
import com.ibm.mapper.model.mode.CBC;
import com.ibm.mapper.model.mode.CCM;
import com.ibm.mapper.model.mode.CFB;
import com.ibm.mapper.model.mode.CTR;
import com.ibm.mapper.model.mode.ECB;
import com.ibm.mapper.model.mode.GCM;
import com.ibm.mapper.model.mode.OFB;
import com.ibm.mapper.model.padding.OAEP;
import com.ibm.mapper.model.padding.PKCS1;
import com.ibm.mapper.model.padding.PKCS5;
import com.ibm.mapper.model.padding.PKCS7;
import com.ibm.mapper.model.protocol.IKE;
import com.ibm.mapper.model.protocol.IPSec;
import com.ibm.mapper.model.protocol.TLS;
import com.ibm.mapper.utils.DetectionLocation;

import io.github.aloubyansky.cryptid.CodeLocation;
import io.github.aloubyansky.cryptid.CryptoAssetProperties;
import io.github.aloubyansky.cryptid.OccurrenceMarks;
import io.github.aloubyansky.cryptid.spec.CryptographyDefs;

/**
 * A finding's model nodes as the assets of an inventory: algorithms, related material and protocols,
 * each with its properties, where it occurs and what it depends on.
 *
 * <p>
 * The assets are those sonar-cryptography's {@code CBOMOutputFile} (1.7.0) made components of,
 * with the same names, properties, occurrences and links, without CycloneDX's model, random
 * bom-refs or the UUIDs it put in material's names. As there:
 *
 * <ul>
 * <li>the nodes are walked from the roots: an algorithm, a key, a protocol, a cipher suite (as a
 * TLS protocol) or the length of a salt, password, IV or nonce is a asset, and so is, unlike
 * there, an IV of unknown length ({@link OwnModels.InitializationVector}); another node's
 * children are walked as the parent's;
 * <li>algorithms and protocols of equal name are one asset, which keeps the first's properties
 * and gains the others' occurrences; material is a asset each;
 * <li>unlike there, children are walked in a fixed order, by their kinds' names, not their
 * map's, which changes from run to run;
 * <li>a asset depends on the assets among its node's children, each once;
 * <li>a key's functions, and its key length, are put under its algorithm before the key is made a
 * asset, as the key's size is its algorithm's;
 * <li>a protocol is a dependency of its parent, but its own children aren't its dependencies:
 * {@code CBOMOutputFile} gave protocols no bom-ref to link from.
 * </ul>
 */
public final class ModeledFinding {

    /** What a asset is. */
    public enum Kind {
        ALGORITHM,
        MATERIAL,
        PROTOCOL
    }

    /**
     * Where a asset occurs.
     *
     * @param location the source file, prefixed with the artifact path
     * @param line the line, or {@code null}
     * @param offset the offset, or {@code null}
     * @param context the API called, the first of the detection's keywords, or {@code null}
     * @param marks what the values the asset was made of there say beyond their constants
     * @param code the code location in the result model, or {@code null} when modeled without one
     */
    public record Occurrence(String location, Integer line, Integer offset, String context, OccurrenceMarks marks,
            CodeLocation code) {

        /** Whether it's the same place as another. */
        boolean at(Occurrence o) {
            return location.equals(o.location) && Objects.equals(line, o.line) && Objects.equals(offset, o.offset)
                    && Objects.equals(context, o.context);
        }
    }

    /**
     * A cipher suite of a protocol.
     *
     * @param name the suite's name
     * @param algorithms its algorithms' assets
     * @param identifiers its identifiers
     */
    public record Suite(String name, List<Asset> algorithms, List<String> identifiers) {
    }

    /** An asset of the finding, with the properties of its kind; the others stay {@code null}. */
    public static final class Asset {

        public final Kind kind;
        /** The name: the algorithm's or protocol's, or material's type, e.g. {@code secret-key}. */
        public final String name;
        public CryptoAssetProperties.Primitive primitive;
        public String parameterSet;
        public String curve;
        public CryptoAssetProperties.Mode mode;
        public CryptoAssetProperties.Padding padding;
        public List<CryptoAssetProperties.CryptoFunction> functions = List.of();
        public String oid;
        public CryptoAssetProperties.MaterialType materialType;
        public Integer size;
        public CryptoAssetProperties.ProtocolType protocolType;
        public String version;
        public List<Suite> suites = List.of();
        public final List<Occurrence> occurrences = new ArrayList<>(1);
        /** The assets it depends on, each once, in the order linked. */
        public final List<Asset> dependsOn = new ArrayList<>(0);

        Asset(Kind kind, String name) {
            this.kind = kind;
            this.name = name;
        }

        /**
         * An algorithm's properties. Its primitive is the model's, with {@code other} or {@code
         * unknown} filled from CycloneDX's registry if its variants agree on one, e.g. {@code kdf} for
         * {@code PBKDF2}. A specific primitive stays: the registry's patterns are narrower than the
         * uses, e.g. CAST5 in GCM is {@code ae}.
         *
         * @return the properties
         */
        public CryptoAssetProperties.Algorithm algorithm() {
            CryptoAssetProperties.Primitive p = primitive;
            if (p == CryptoAssetProperties.Primitive.OTHER || p == CryptoAssetProperties.Primitive.UNKNOWN) {
                final Optional<String> registered = CryptographyDefs.get().primitive(name);
                if (registered.isPresent()) {
                    p = CryptoAssetProperties.Primitive.valueOf(registered.get().toUpperCase(Locale.ROOT).replace('-', '_'));
                }
            }
            return new CryptoAssetProperties.Algorithm(p, parameterSet, curve, mode, padding, new LinkedHashSet<>(functions),
                    oid);
        }

        /** Adds an occurrence, or the marks of one at the same place to it. */
        void occurs(Occurrence occurrence) {
            for (int i = 0; i < occurrences.size(); i++) {
                final Occurrence s = occurrences.get(i);
                if (s.at(occurrence)) {
                    final OccurrenceMarks m = s.marks().merge(occurrence.marks());
                    if (m != s.marks()) {
                        occurrences.set(i, new Occurrence(s.location(), s.line(), s.offset(), s.context(), m, s.code()));
                    }
                    return;
                }
            }
            occurrences.add(occurrence);
        }

        /** Adds a dependency, unless it has it. */
        void dependsOn(Asset asset) {
            if (!dependsOn.contains(asset)) {
                dependsOn.add(asset);
            }
        }

        @Override
        public String toString() {
            return name;
        }
    }

    /** The assets, in the order made. */
    public final List<Asset> assets = new ArrayList<>();
    /** Algorithms and protocols by name, which identifies them within a finding. */
    private final Map<String, Asset> byName = new HashMap<>();
    /** The marks of the values nodes were made of, by their detection location, the object. */
    private final Map<DetectionLocation, OccurrenceMarks> marks;
    /** Code locations by {@link CryptoAssetModeler#locationKey}. */
    private final Map<String, CodeLocation> locations;

    private ModeledFinding(Map<DetectionLocation, OccurrenceMarks> marks, Map<String, CodeLocation> locations) {
        this.marks = marks;
        this.locations = locations;
    }

    /**
     * All code locations touched by this finding's events.
     *
     * @return the code locations
     */
    public Collection<CodeLocation> locations() {
        return locations.values();
    }

    /**
     * Makes a finding's assets without code locations, e.g. in tests.
     *
     * @param nodes the finding's model nodes
     * @param marks the marks of the values the nodes were made of, by their detection location,
     *        the object
     * @return the assets
     */
    static ModeledFinding of(List<INode> nodes, Map<DetectionLocation, OccurrenceMarks> marks) {
        return of(nodes, marks, Map.of());
    }

    /**
     * Makes a finding's assets. Mutates keys' subtrees, as {@code CBOMOutputFile} did: their
     * functions and length move under their algorithm.
     *
     * @param nodes the finding's model nodes
     * @param marks the marks of the values the nodes were made of, by their detection location,
     *        the object
     * @param locations the code locations of the nodes' detection locations, by {@link
     *        CryptoAssetModeler#locationKey}
     * @return the assets
     */
    static ModeledFinding of(List<INode> nodes, Map<DetectionLocation, OccurrenceMarks> marks,
            Map<String, CodeLocation> locations) {
        final ModeledFinding p = new ModeledFinding(marks, locations);
        p.add(null, nodes);
        final Set<String> keyWraps = keyWraps(nodes, null);
        if (keyWraps != null) {
            for (Asset asset : p.assets) {
                if (asset.kind == Kind.ALGORITHM && asset.primitive == CryptoAssetProperties.Primitive.OTHER
                        && keyWraps.contains(asset.name)) {
                    asset.primitive = CryptoAssetProperties.Primitive.KEY_WRAP;
                }
            }
        }
        return p;
    }

    /** Adds the names of the key wraps among nodes and their children to a set, made on the first one. */
    private static Set<String> keyWraps(Collection<INode> nodes, Set<String> found) {
        for (INode n : nodes) {
            if (n.getKind() == KeyWrap.class) {
                if (found == null) {
                    found = new HashSet<>();
                }
                found.add(n.asString());
            }
            if (n.hasChildren()) {
                found = keyWraps(n.getChildren().values(), found);
            }
        }
        return found;
    }

    private void add(Asset parent, Iterable<INode> nodes) {
        for (INode node : nodes) {
            if (node instanceof Algorithm algorithm) {
                algorithm(parent, algorithm);
            } else if (node instanceof Key key) {
                key(parent, key);
            } else if (node instanceof Protocol protocol) {
                protocol(parent, protocol);
            } else if (node instanceof CipherSuite suite) {
                cipherSuite(parent, suite);
            } else if (node instanceof SaltLength || node instanceof PasswordLength
                    || node instanceof InitializationVectorLength
                    || node instanceof NonceLength || node instanceof OwnModels.InitializationVector) {
                material(parent, node, ((IProperty) node).getDetectionContext());
            } else if (node.hasChildren()) {
                add(parent, children(node));
            }
        }
    }

    /** An algorithm's asset, made or found by name. */
    private Asset algorithm(Asset parent, Algorithm node) {
        final Map<Class<? extends INode>, INode> children = node.getChildren();
        final Asset asset = new Asset(Kind.ALGORITHM, node.asString());
        asset.mode = mode(children.get(Mode.class));
        if (children.get(EllipticCurve.class) instanceof EllipticCurve curve) {
            asset.curve = curve.asString();
        }
        final INode set = oneOf(children.get(KeyLength.class), children.get(DigestSize.class), children.get(BlockSize.class),
                children.get(ParameterSetIdentifier.class));
        asset.parameterSet = set == null ? null : set.asString();
        asset.padding = padding(oneOf(children.get(OAEP.class), children.get(Padding.class)));
        asset.functions = functions(children);
        asset.primitive = primitive(node);
        if (children.get(Oid.class) instanceof Oid oid) {
            asset.oid = oid.getValue();
        }
        asset.occurs(occurrence(node.getDetectionContext()));
        return linked(parent, asset, node, true);
    }

    private void key(Asset parent, Key node) {
        // as CBOMOutputFile: a key's functions and length are its algorithm's
        pushDown(node, Functionality.getKinds(), true);
        pushDown(node, List.of(KeyLength.class), false);
        material(parent, node, node.getDetectionContext());
    }

    private void protocol(Asset parent, Protocol node) {
        final Map<Class<? extends INode>, INode> children = node.getChildren();
        final Asset asset = new Asset(Kind.PROTOCOL, node.asString());
        asset.protocolType = protocolType(node);
        final INode version = children.get(Version.class);
        asset.version = version == null ? null : version.asString();
        if (children.get(CipherSuiteCollection.class) instanceof CipherSuiteCollection suites) {
            asset.suites = suites(suites.getCollection());
        }
        asset.occurs(occurrence(node.getDetectionContext()));
        protocolLinked(parent, asset, node);
    }

    private void cipherSuite(Asset parent, CipherSuite node) {
        final TLS tls = new TLS(node.getDetectionContext());
        final Asset asset = new Asset(Kind.PROTOCOL, tls.asString());
        asset.protocolType = CryptoAssetProperties.ProtocolType.TLS;
        asset.suites = suites(List.of(node));
        asset.occurs(occurrence(node.getDetectionContext()));
        protocolLinked(parent, asset, node);
    }

    /** A protocol's asset: linked from its parent, its children walked as top-level nodes. */
    private void protocolLinked(Asset parent, Asset asset, INode node) {
        final Asset kept = byName.putIfAbsent(asset.name, asset);
        final Asset p = kept == null ? asset : merged(kept, asset);
        if (kept == null) {
            assets.add(p);
        }
        if (parent != null) {
            parent.dependsOn(p);
        }
        if (node.hasChildren()) {
            add(null, children(node));
        }
    }

    /** The suites' assets, their algorithms made or found by name, not linked to the protocol. */
    private List<Suite> suites(List<CipherSuite> suites) {
        final List<Suite> result = new ArrayList<>(suites.size());
        for (CipherSuite s : suites) {
            final List<Asset> algorithms = new ArrayList<>();
            s.getAssetCollection().ifPresent(c -> {
                for (INode asset : c.getCollection()) {
                    if (asset instanceof Algorithm a) {
                        algorithms.add(algorithm(null, a));
                    }
                }
            });
            final List<String> identifiers = new ArrayList<>();
            s.getIdentifierCollection().ifPresent(c -> {
                for (Identifier i : c.getCollection()) {
                    identifiers.add(i.getValue());
                }
            });
            result.add(new Suite(s.getName(), algorithms, identifiers));
        }
        return result;
    }

    /** Material's asset, one per node. */
    private void material(Asset parent, INode node, DetectionLocation location) {
        final Asset asset = new Asset(Kind.MATERIAL, materialName(node));
        asset.materialType = materialType(node);
        asset.size = size(oneOf(node.getChildren().get(KeyLength.class), node));
        if (node instanceof OwnModels.InitializationVector iv) {
            iv.locations().forEach(l -> asset.occurs(occurrence(l)));
        } else {
            asset.occurs(occurrence(location));
        }
        linked(parent, asset, node, false);
    }

    /** Adds a asset, or merges it into the one of its name; links it from its parent, and walks its node's children. */
    private Asset linked(Asset parent, Asset asset, INode node, boolean byNameToo) {
        Asset p = asset;
        if (byNameToo) {
            final Asset kept = byName.putIfAbsent(asset.name, asset);
            if (kept != null) {
                p = merged(kept, asset);
            } else {
                assets.add(asset);
            }
        } else {
            assets.add(asset);
        }
        if (parent != null) {
            parent.dependsOn(p);
        }
        if (node.hasChildren()) {
            add(p, children(node));
        }
        return p;
    }

    /**
     * The asset kept for a name, with another's occurrences. Its properties are the first node's, as
     * in {@code CBOMOutputFile}: merging functions instead would give a cipher its key's, e.g. the
     * {@code keygen} of the {@code SecretKeySpec} a cipher of the same name is given.
     */
    private static Asset merged(Asset kept, Asset other) {
        other.occurrences.forEach(kept::occurs);
        return kept;
    }

    /**
     * A node's children in a fixed order, by their kinds' names: the children's map is keyed by
     * class, whose hash is an object's, so its order changes from run to run, and with it which of
     * two equally named nodes a finding keeps.
     */
    static List<INode> children(INode node) {
        final List<INode> children = new ArrayList<>(node.getChildren().values());
        if (children.size() > 1) {
            children.sort(Comparator.comparing(c -> c.getKind().getName()));
        }
        return children;
    }

    private Occurrence occurrence(DetectionLocation l) {
        final String context = l.keywords().isEmpty() ? null : l.keywords().get(0);
        final CodeLocation code = locations.isEmpty() ? null
                : locations.get(CryptoAssetModeler.locationKey(l.filePath(), l.lineNumber() == null ? 0 : l.lineNumber(),
                        context));
        return new Occurrence(l.filePath(), l.lineNumber(), l.offSet(), context,
                marks.getOrDefault(l, OccurrenceMarks.NONE), code);
    }

    /** As {@code Utils.pushNodesDownToFirstMatch}: moves, or copies, a key's nodes of some kinds under its first primitive. */
    private static void pushDown(INode key, List<Class<? extends INode>> kinds, boolean remove) {
        for (Class<? extends INode> primitive : IPrimitive.getKinds()) {
            final INode to = key.getChildren().get(primitive);
            if (to != null) {
                for (Class<? extends INode> kind : kinds) {
                    final INode n = key.getChildren().get(kind);
                    if (n != null) {
                        to.put(n);
                        if (remove) {
                            key.removeChildOfType(kind);
                        }
                    }
                }
                return;
            }
        }
    }

    private static INode oneOf(INode... nodes) {
        for (INode n : nodes) {
            if (n != null) {
                return n;
            }
        }
        return null;
    }

    private static CryptoAssetProperties.Mode mode(INode mode) {
        if (mode == null) {
            return null;
        }
        if (mode instanceof CBC) {
            return CryptoAssetProperties.Mode.CBC;
        } else if (mode instanceof CCM) {
            return CryptoAssetProperties.Mode.CCM;
        } else if (mode instanceof CFB) {
            return CryptoAssetProperties.Mode.CFB;
        } else if (mode instanceof CTR) {
            return CryptoAssetProperties.Mode.CTR;
        } else if (mode instanceof ECB) {
            return CryptoAssetProperties.Mode.ECB;
        } else if (mode instanceof GCM) {
            return CryptoAssetProperties.Mode.GCM;
        } else if (mode instanceof OFB) {
            return CryptoAssetProperties.Mode.OFB;
        }
        return CryptoAssetProperties.Mode.OTHER;
    }

    private static CryptoAssetProperties.Padding padding(INode padding) {
        if (padding == null) {
            return null;
        }
        if (padding instanceof OAEP) {
            return CryptoAssetProperties.Padding.OAEP;
        } else if (padding instanceof PKCS5) {
            return CryptoAssetProperties.Padding.PKCS5;
        } else if (padding instanceof PKCS7) {
            return CryptoAssetProperties.Padding.PKCS7;
        } else if (padding instanceof PKCS1) {
            return CryptoAssetProperties.Padding.PKCS1V15;
        }
        return CryptoAssetProperties.Padding.OTHER;
    }

    /** The functions among an algorithm's children, in {@code CBOMOutputFile}'s order. */
    private static List<CryptoAssetProperties.CryptoFunction> functions(Map<Class<? extends INode>, INode> children) {
        List<CryptoAssetProperties.CryptoFunction> result = null;
        for (Class<? extends INode> kind : FUNCTIONS) {
            final INode n = children.get(kind);
            if (n instanceof Functionality) {
                if (result == null) {
                    result = new ArrayList<>(2);
                }
                result.add(function(n));
            }
        }
        return result == null ? List.of() : result;
    }

    private static final List<Class<? extends INode>> FUNCTIONS = List.of(Decapsulate.class, Decrypt.class, Digest.class,
            Encapsulate.class,
            Encrypt.class, Generate.class, KeyDerivation.class, KeyGeneration.class, Sign.class, Tag.class, Verify.class);

    private static CryptoAssetProperties.CryptoFunction function(INode n) {
        if (n.is(Tag.class)) {
            return CryptoAssetProperties.CryptoFunction.TAG;
        } else if (n.is(Sign.class)) {
            return CryptoAssetProperties.CryptoFunction.SIGN;
        } else if (n.is(Digest.class)) {
            return CryptoAssetProperties.CryptoFunction.DIGEST;
        } else if (n.is(Verify.class)) {
            return CryptoAssetProperties.CryptoFunction.VERIFY;
        } else if (n.is(Decrypt.class)) {
            return CryptoAssetProperties.CryptoFunction.DECRYPT;
        } else if (n.is(Encrypt.class)) {
            return CryptoAssetProperties.CryptoFunction.ENCRYPT;
        } else if (n.is(Generate.class)) {
            return CryptoAssetProperties.CryptoFunction.GENERATE;
        } else if (n.is(Decapsulate.class)) {
            return CryptoAssetProperties.CryptoFunction.DECAPSULATE;
        } else if (n.is(Encapsulate.class)) {
            return CryptoAssetProperties.CryptoFunction.ENCAPSULATE;
        } else if (n.is(KeyDerivation.class)) {
            return CryptoAssetProperties.CryptoFunction.KEYDERIVE;
        } else if (n.is(KeyGeneration.class)) {
            return CryptoAssetProperties.CryptoFunction.KEYGEN;
        }
        return CryptoAssetProperties.CryptoFunction.OTHER;
    }

    /** sonar-cryptography's primitive of a node, before cryptid's corrections. */
    private static CryptoAssetProperties.Primitive primitive(INode p) {
        if (p.is(AuthenticatedEncryption.class)) {
            return CryptoAssetProperties.Primitive.AE;
        } else if (p.is(BlockCipher.class)) {
            return CryptoAssetProperties.Primitive.BLOCK_CIPHER;
        } else if (p.is(Mac.class)) {
            return CryptoAssetProperties.Primitive.MAC;
        } else if (p.is(MessageDigest.class)) {
            return CryptoAssetProperties.Primitive.HASH;
        } else if (p.is(KeyDerivationFunction.class) || p.is(PasswordBasedKeyDerivationFunction.class)
                || p.is(PasswordBasedEncryption.class)) {
            return CryptoAssetProperties.Primitive.KDF;
        } else if (p.is(PseudorandomNumberGenerator.class)) {
            return CryptoAssetProperties.Primitive.DRBG;
        } else if (p.is(Signature.class) || p.is(ProbabilisticSignatureScheme.class)) {
            return CryptoAssetProperties.Primitive.SIGNATURE;
        } else if (p.is(StreamCipher.class)) {
            return CryptoAssetProperties.Primitive.STREAM_CIPHER;
        } else if (p.is(PublicKeyEncryption.class)) {
            return CryptoAssetProperties.Primitive.PKE;
        } else if (p.is(KeyAgreement.class)) {
            return CryptoAssetProperties.Primitive.KEY_AGREE;
        } else if (p.is(KeyEncapsulationMechanism.class)) {
            return CryptoAssetProperties.Primitive.KEM;
        } else if (p.is(ExtendableOutputFunction.class)) {
            return CryptoAssetProperties.Primitive.XOF;
        } else if (p.is(Unknown.class) && "unknown".equals(p.asString())) {
            // an algorithm nothing is known about, of an API that may create several kinds
            return CryptoAssetProperties.Primitive.UNKNOWN;
        }
        return CryptoAssetProperties.Primitive.OTHER;
    }

    private static CryptoAssetProperties.ProtocolType protocolType(Protocol p) {
        if (p instanceof TLS) {
            return CryptoAssetProperties.ProtocolType.TLS;
        } else if (p instanceof IPSec) {
            return CryptoAssetProperties.ProtocolType.IPSEC;
        } else if (p instanceof IKE) {
            return CryptoAssetProperties.ProtocolType.IKE;
        }
        return CryptoAssetProperties.ProtocolType.OTHER;
    }

    /** Material's name, its type as CycloneDX writes it, without {@code CBOMOutputFile}'s UUID. */
    private static String materialName(INode n) {
        if (n instanceof SaltLength) {
            return "salt";
        } else if (n instanceof PasswordLength) {
            return "password";
        } else if (n instanceof PrivateKey) {
            return "private-key";
        } else if (n instanceof PublicKey) {
            return "public-key";
        } else if (n instanceof SecretKey) {
            return "secret-key";
        } else if (n instanceof Key) {
            return "key";
        } else if (n instanceof NonceLength) {
            return "nonce";
        } else if (n instanceof InitializationVectorLength || n instanceof OwnModels.InitializationVector) {
            return "iv";
        } else if (n instanceof TagLength) {
            return "tag";
        }
        return "";
    }

    private static CryptoAssetProperties.MaterialType materialType(INode n) {
        if (n instanceof SaltLength) {
            return CryptoAssetProperties.MaterialType.SALT;
        } else if (n instanceof PasswordLength) {
            return CryptoAssetProperties.MaterialType.PASSWORD;
        } else if (n.is(SecretKey.class) || n.is(Key.class)) {
            return CryptoAssetProperties.MaterialType.SECRET_KEY;
        } else if (n.is(PrivateKey.class)) {
            return CryptoAssetProperties.MaterialType.PRIVATE_KEY;
        } else if (n.is(PublicKey.class)) {
            return CryptoAssetProperties.MaterialType.PUBLIC_KEY;
        } else if (n instanceof NonceLength) {
            return CryptoAssetProperties.MaterialType.NONCE;
        } else if (n instanceof InitializationVectorLength || n instanceof OwnModels.InitializationVector) {
            return CryptoAssetProperties.MaterialType.INITIALIZATION_VECTOR;
        } else if (n instanceof TagLength) {
            return CryptoAssetProperties.MaterialType.TAG;
        }
        return null;
    }

    private static Integer size(INode n) {
        if (n instanceof SaltLength s) {
            return s.getValue();
        } else if (n instanceof PasswordLength s) {
            return s.getValue();
        } else if (n instanceof KeyLength s) {
            return s.getValue();
        } else if (n instanceof NonceLength s) {
            return s.getValue();
        } else if (n instanceof InitializationVectorLength s) {
            return s.getValue();
        } else if (n instanceof TagLength s) {
            return s.getValue();
        }
        return null;
    }
}
