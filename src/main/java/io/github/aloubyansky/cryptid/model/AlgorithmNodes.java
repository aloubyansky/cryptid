package io.github.aloubyansky.cryptid.model;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.AuthenticatedEncryption;
import com.ibm.mapper.model.BlockCipher;
import com.ibm.mapper.model.BlockSize;
import com.ibm.mapper.model.DigestSize;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.ExtendableOutputFunction;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.IPrimitive;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.KeyAgreement;
import com.ibm.mapper.model.KeyDerivationFunction;
import com.ibm.mapper.model.KeyEncapsulationMechanism;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.KeyWrap;
import com.ibm.mapper.model.Mac;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.Mode;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.Padding;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.PasswordBasedEncryption;
import com.ibm.mapper.model.PasswordBasedKeyDerivationFunction;
import com.ibm.mapper.model.ProbabilisticSignatureScheme;
import com.ibm.mapper.model.PseudorandomNumberGenerator;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.StreamCipher;
import com.ibm.mapper.model.Unknown;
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

import io.github.aloubyansky.cryptid.CryptoAssetProperties;
import io.github.aloubyansky.cryptid.spec.CryptographyDefs;

/**
 * Reads the algorithms out of sonar-cryptography's model nodes, as its {@code CBOMOutputFile} (1.7.0)
 * made components of them, with the same names and properties:
 *
 * <ul>
 * <li>an algorithm among another's children is a part of that one; another node's children are the
 * parent's; those under a key are nothing's part;
 * <li>algorithms of equal name are one, which keeps the first's properties;
 * <li>unlike there, children are walked in a fixed order, by their kinds' names, not their map's,
 * which changes from run to run;
 * <li>a key's functions, and its length, are its algorithm's.
 * </ul>
 */
final class AlgorithmNodes {

    /** An algorithm. */
    static final class Node {

        final String name;
        /** The algorithms among its node's children, each once, in the order linked. */
        final List<Node> parts = new ArrayList<>(0);
        private CryptoAssetProperties.Primitive primitive;
        private String parameterSet;
        private String curve;
        private CryptoAssetProperties.Mode mode;
        private CryptoAssetProperties.Padding padding;
        private List<CryptoAssetProperties.CryptoFunction> functions = List.of();
        private String oid;

        private Node(String name) {
            this.name = name;
        }

        /**
         * Its properties. Its primitive is the model's, with {@code other} or {@code unknown} filled
         * from CycloneDX's registry if its variants agree on one, e.g. {@code kdf} for {@code PBKDF2}.
         * A specific primitive stays: the registry's patterns are narrower than the uses, e.g. CAST5
         * in GCM is {@code ae}.
         *
         * @return the properties
         */
        CryptoAssetProperties.Algorithm properties() {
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

        @Override
        public String toString() {
            return name;
        }
    }

    /** By name, which identifies them, in the order made. */
    private final Map<String, Node> algorithms = new LinkedHashMap<>(4);

    private AlgorithmNodes() {
    }

    /**
     * Reads the algorithms out of nodes. Changes keys' subtrees, as {@code CBOMOutputFile} did: their
     * functions and length move under their algorithm.
     *
     * @param nodes the finished nodes
     * @return the algorithms, each before its parts
     */
    static List<Node> of(List<INode> nodes) {
        final AlgorithmNodes result = new AlgorithmNodes();
        result.add(null, nodes);
        final Set<String> keyWraps = keyWraps(nodes, null);
        if (keyWraps != null) {
            for (Node a : result.algorithms.values()) {
                if (a.primitive == CryptoAssetProperties.Primitive.OTHER && keyWraps.contains(a.name)) {
                    a.primitive = CryptoAssetProperties.Primitive.KEY_WRAP;
                }
            }
        }
        return List.copyOf(result.algorithms.values());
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

    private void add(Node parent, List<INode> nodes) {
        for (INode node : nodes) {
            if (node instanceof Algorithm algorithm) {
                algorithm(parent, algorithm);
            } else if (node instanceof Key) {
                // as CBOMOutputFile: a key's functions and length are its algorithm's
                pushDown(node, Functionality.getKinds(), true);
                pushDown(node, List.of(KeyLength.class), false);
                add(null, children(node));
            } else if (node.hasChildren()) {
                add(parent, children(node));
            }
        }
    }

    private void algorithm(Node parent, Algorithm node) {
        Node a = algorithms.get(node.asString());
        if (a == null) {
            a = new Node(node.asString());
            algorithms.put(a.name, a);
            final Map<Class<? extends INode>, INode> children = node.getChildren();
            a.mode = mode(children.get(Mode.class));
            if (children.get(EllipticCurve.class) instanceof EllipticCurve curve) {
                a.curve = curve.asString();
            }
            final INode set = oneOf(children.get(KeyLength.class), children.get(DigestSize.class),
                    children.get(BlockSize.class), children.get(ParameterSetIdentifier.class));
            a.parameterSet = set == null ? null : set.asString();
            a.padding = padding(oneOf(children.get(OAEP.class), children.get(Padding.class)));
            a.functions = functions(children);
            a.primitive = primitive(node);
            if (children.get(Oid.class) instanceof Oid oid) {
                a.oid = oid.getValue();
            }
        }
        if (parent != null && !parent.parts.contains(a)) {
            parent.parts.add(a);
        }
        if (node.hasChildren()) {
            add(a, children(node));
        }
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
}
