package io.github.aloubyansky.cryptid.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.ibm.engine.model.IValue;
import com.ibm.engine.model.context.IDetectionContext;
import com.ibm.engine.model.context.SecretKeyContext;
import com.ibm.engine.rule.IBundle;
import com.ibm.mapper.mapper.ssl.CipherSuiteMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.BlockSize;
import com.ibm.mapper.model.CipherSuite;
import com.ibm.mapper.model.DigestSize;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.NodeOrigin;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.TagLength;
import com.ibm.mapper.model.Unknown;
import com.ibm.mapper.model.algorithms.MLDSA;
import com.ibm.mapper.model.algorithms.MLKEM;
import com.ibm.mapper.utils.DetectionLocation;

import io.github.aloubyansky.cryptid.OccurrenceMarks;
import io.github.aloubyansky.cryptid.detection.CryptoDetector;
import io.github.aloubyansky.cryptid.detection.CryptoEvent;
import io.github.aloubyansky.cryptid.detection.DetectionSite;
import io.github.aloubyansky.cryptid.model.AlgorithmDescription.Match;
import io.github.aloubyansky.cryptid.model.AlgorithmQuery.Parameter;
import io.github.aloubyansky.cryptid.model.AlgorithmQuery.Part;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.ApiSpec;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.Arg;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.Context;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.ObjectKind;
import io.github.aloubyansky.cryptid.spec.RegistryNames;

/**
 * The algorithms sonar-cryptography's translators know, one at a time: its rules see an algorithm
 * with its parts, never with a key. Not thread-safe, as {@link
 * CryptoAssetModeler} isn't.
 */
public final class TranslatedAlgorithms implements AlgorithmCatalog {

    /** The method creating a JCA service's object, by its name. */
    private static final String GET_INSTANCE = "#getInstance(";

    /** Bouncy Castle's constants for parameter sets, e.g. {@code MLKEMParameters.ml_kem_512}. */
    private static final Pattern LATTICE = Pattern.compile("ml_(kem|dsa)_(\\d+)");

    private final CryptoAssetModeler modeler;
    private final RegistryNames names;
    private final CipherSuiteMapper suites = new CipherSuiteMapper();
    /** The nodes made, for {@link #somewhere}. */
    private int nodes;

    /**
     * Creates a catalog.
     *
     * @param modeler the translators
     * @param names the names providers register, telling which a JCA service rejects
     */
    public TranslatedAlgorithms(CryptoAssetModeler modeler, RegistryNames names) {
        this.modeler = modeler;
        this.names = names;
    }

    @Override
    public AlgorithmDescription describe(AlgorithmQuery query) {
        return describe(query, query.api().context());
    }

    private AlgorithmDescription describe(AlgorithmQuery query, Context context) {
        final List<AlgorithmDescription> apart = new ArrayList<>(0);
        final INode node = node(query, context, apart);
        final List<INode> finished = modeler.finish(List.of(node));
        // with its parts: a mode is an algorithm the translators know once it has an engine
        final Match match = query.name() != null && misfit(query, context, finished)
                ? Match.MISFIT
                : known(finished.get(0)) ? Match.KNOWN : Match.UNKNOWN;
        final AlgorithmDescription d = description(finished, match, apart);
        // the library names an EC algorithm by its curve only if it makes one of the curve itself
        return query.parameters().get(Parameter.CURVE) instanceof String curve && "EC".equals(d.algorithm().name())
                ? new AlgorithmDescription(new AssetContent("EC-" + curve, d.algorithm().properties()), d.ownAssets(), match)
                : d;
    }

    /**
     * Whether an API has no algorithm of the name. Of a JCA service, the providers' registrations say
     * so, and the translators only of a name no provider registers: they look for a {@code Mac}'s name
     * among those of MACs only, and a key generator's among all.
     */
    private boolean misfit(AlgorithmQuery query, Context context, List<INode> finished) {
        final String api = query.api().api();
        final int method = api.indexOf(GET_INSTANCE);
        if (method > 0 && (api.startsWith("java.security.") || api.startsWith("javax.crypto."))) {
            final String type = api.substring(api.lastIndexOf('.', method) + 1, method);
            if (names.rejects(type, query.name())) {
                return true;
            }
            if (!names.registered(type, query.name()).isEmpty()) {
                return false;
            }
        }
        final IDetectionContext c = CryptoContexts.context(context);
        return c instanceof SecretKeyContext && noSecretKey(query.name()) || !CryptoAssetModeler.fitsApi(c, finished);
    }

    /** The services whose algorithms take a secret key, or make one. */
    private static final List<String> SECRET_KEY_SERVICES = List.of("Cipher", "Mac", "KeyGenerator", "SecretKeyFactory", "KDF");

    /** Whether providers have a name only for services without secret keys, e.g. SHA256withRSAandMGF1 for signatures. */
    private boolean noSecretKey(String name) {
        for (String type : SECRET_KEY_SERVICES) {
            if (!names.rejects(type, name)) {
                return false;
            }
        }
        return true;
    }

    @Override
    public CipherSuiteDescription cipherSuite(String name) {
        final DetectionLocation at = CryptoAssetModeler.location(CryptoContexts.library("Jca"), somewhere(), "");
        // Java takes the prefix SSL_ for TLS_, which the mapper's table doesn't have
        final String standard = name.startsWith("SSL_") ? "TLS_" + name.substring(4) : name;
        // the mapper gives a name it doesn't know a suite without algorithms, so its table is asked
        if (CipherSuiteMapper.findCipherSuite(standard).isEmpty()
                || !(suites.parse(standard, at).orElse(null) instanceof CipherSuite suite)) {
            return new CipherSuiteDescription(name, List.of(), List.of(), false);
        }
        final List<AlgorithmDescription> algorithms = new ArrayList<>(4);
        suite.getAssetCollection().ifPresent(c -> {
            for (INode node : c.getCollection()) {
                if (node instanceof Algorithm) {
                    // the mapper puts the suite's digest under its authentication, as if it were the
                    // signature's: it's what keys are derived with, and the signature's is negotiated
                    final INode digest = node.hasChildOfType(MessageDigest.class).orElse(null);
                    if (digest != null) {
                        node.removeChildOfType(MessageDigest.class);
                    }
                    algorithms.add(ofSuite(node));
                    if (digest != null) {
                        algorithms.add(ofSuite(digest));
                    }
                }
            }
        });
        final List<String> identifiers = new ArrayList<>(2);
        suite.getIdentifierCollection().ifPresent(c -> c.getCollection().forEach(i -> identifiers.add(i.getValue())));
        return new CipherSuiteDescription(name, identifiers, algorithms, true);
    }

    private AlgorithmDescription ofSuite(INode algorithm) {
        final List<INode> finished = modeler.finish(List.of(algorithm));
        return description(finished, known(finished.get(0)) ? Match.KNOWN : Match.UNKNOWN, new ArrayList<>(0));
    }

    /**
     * The description of the algorithm finished nodes are of.
     *
     * @param apart descriptions of parts the nodes couldn't hold; added to
     */
    private static AlgorithmDescription description(List<INode> finished, Match match, List<AlgorithmDescription> apart) {
        final Set<AlgorithmNodes.Node> done = Collections.newSetFromMap(new IdentityHashMap<>());
        AlgorithmDescription result = null;
        for (AlgorithmNodes.Node a : AlgorithmNodes.of(finished)) {
            // the first is the algorithm itself, made before its parts
            if (!done.contains(a)) {
                final AlgorithmDescription d = description(a, match, done,
                        Collections.newSetFromMap(new IdentityHashMap<>(4)));
                if (result == null) {
                    result = d;
                } else {
                    apart.add(d);
                }
            }
        }
        if (result == null) {
            throw new IllegalStateException("No algorithm in " + finished);
        }
        if (apart.isEmpty()) {
            return result;
        }
        apart.addAll(0, result.ownAssets());
        return new AlgorithmDescription(result.algorithm(), apart, match);
    }

    /**
     * An algorithm's description, with those of the algorithms under it.
     *
     * @param within those this one is a part of: two may share one, e.g. a digest, but none is its own
     */
    private static AlgorithmDescription description(AlgorithmNodes.Node node, Match match, Set<AlgorithmNodes.Node> done,
            Set<AlgorithmNodes.Node> within) {
        done.add(node);
        within.add(node);
        final List<AlgorithmDescription> own = new ArrayList<>(node.parts.size());
        for (AlgorithmNodes.Node a : node.parts) {
            if (!within.contains(a)) {
                own.add(description(a, Match.KNOWN, done, within));
            }
        }
        within.remove(node);
        return new AlgorithmDescription(new AssetContent(node.name, node.properties()), own, match);
    }

    /**
     * An algorithm's node with its parameters' and parts' under it.
     *
     * @param apart where to add the description of a part the node can't hold, having another of its kind
     */
    private INode node(AlgorithmQuery query, Context context, List<AlgorithmDescription> apart) {
        final ApiSpec api = query.api();
        final IDetectionContext c = CryptoContexts.context(context);
        final IBundle library = CryptoContexts.library(api.library());
        final DetectionSite site = somewhere();
        final DetectionLocation at = CryptoAssetModeler.location(library, site, "");
        final INode node = own(query, c, library, site, at)
                // what an API states may be only what the call does, e.g. sign
                .filter(n -> algorithm(n) != null)
                .orElseGet(() -> new Algorithm(
                        query.name() == null || CryptoEvent.UNKNOWN_ALGORITHM.equals(query.name()) ? "unknown" : query.name(),
                        CryptoAssetModeler.unknownKind(c), at));
        // a key factory's or generator's algorithm is under the key the translators make of it
        final INode algorithm = algorithm(node);
        if (query.keySize() != null) {
            algorithm.put(new KeyLength(query.keySize(), at));
        }
        if (!query.parameters().isEmpty()) {
            new EnumMap<>(query.parameters()).forEach((p, value) -> algorithm.put(parameter(p, value, at)));
        }
        for (Part part : query.parts()) {
            final Context role = CryptoDetector.role(part.argument().roles(), context, part.algorithm().api());
            if (part.algorithm().api().creates() == ObjectKind.PARAMETERS) {
                // describes the algorithm and may be none itself, e.g. a padding
                own(part.algorithm(), CryptoContexts.context(role), library, site, at).ifPresent(algorithm::put);
                // what else they name is the algorithm's too, e.g. its mask generation function
                for (Part further : part.algorithm().parts()) {
                    put(algorithm, further.algorithm(), role, apart);
                }
                continue;
            }
            put(algorithm, part.algorithm(), role, apart);
        }
        return node;
    }

    private void put(INode algorithm, AlgorithmQuery part, Context role, List<AlgorithmDescription> apart) {
        final INode child = node(part, role, apart);
        final INode there = algorithm.hasChildOfType(child.getKind()).orElse(null);
        if (there == null || there.getOrigin() != NodeOrigin.DETECTED) {
            algorithm.put(child);
        } else if (!there.asString().equals(child.asString())) {
            // a node holds one child of a kind
            apart.add(describe(part, role));
        }
    }

    /**
     * A place for a node: where the algorithm is, is the caller's to know, but each node needs one of
     * its own. The reorganizer skips a rule for a node equal to the last it applied it to, and nodes
     * of one name and place are equal: of padding over a mode over an engine, the first two are both
     * {@code unknown}, and the engine wouldn't be merged into them.
     */
    private DetectionSite somewhere() {
        return new DetectionSite("", ++nodes, "", "", null, OccurrenceMarks.NONE);
    }

    /** The node of what the API or the name says, or empty if it isn't known. */
    private Optional<INode> own(AlgorithmQuery query, IDetectionContext context, IBundle library, DetectionSite site,
            DetectionLocation at) {
        final ApiSpec api = query.api();
        if (query.name() == null) {
            if (api.action() == null) {
                return Optional.empty();
            }
            return api.model() != null ? OwnModels.create(api.model(), at)
                    : ValueFactories.action(api.action(), site)
                            .flatMap(a -> modeler.translate(library, a, context, ""));
        }
        if (api.model() != null && CryptoEvent.UNKNOWN_ALGORITHM.equals(query.name())) {
            // a model of our own would take the marker for a name
            return Optional.empty();
        }
        final Matcher lattice = LATTICE.matcher(query.name());
        if (lattice.matches()) {
            // the translators make only the parameter set of Bouncy Castle's constant, not its algorithm
            final int set = Integer.parseInt(lattice.group(2));
            return Optional.of("kem".equals(lattice.group(1)) ? new MLKEM(set, at) : new MLDSA(set, at));
        }
        for (Arg arg : api.args()) {
            if (AlgorithmQuery.isName(arg)) {
                final Optional<IValue<DetectionSite>> value = ValueFactories
                        .value(new CryptoEvent.Value(arg.value(), query.name(), site));
                return api.model() != null ? OwnModels.named(api.model(), query.name(), at)
                        : value.flatMap(v -> modeler.translate(library, v, context, ""));
            }
        }
        throw new IllegalArgumentException(api.api() + " takes no algorithm's name, given " + query.name());
    }

    private static INode parameter(Parameter p, Object value, DetectionLocation at) {
        return switch (p) {
            case BLOCK_SIZE -> new BlockSize((Integer) value, at);
            case DIGEST_SIZE -> new DigestSize((Integer) value, at);
            case TAG_SIZE -> new TagLength((Integer) value, at);
            case CURVE -> new EllipticCurve((String) value, at);
            case PARAMETER_SET -> new ParameterSetIdentifier((String) value, at);
        };
    }

    /** The algorithm a node is, or has right under it, as a key does; {@code null} if there is none. */
    private static INode algorithm(INode node) {
        if (node instanceof Algorithm) {
            return node;
        }
        for (INode child : AlgorithmNodes.children(node)) {
            if (child instanceof Algorithm) {
                return child;
            }
        }
        return null;
    }

    /** Whether the translators know a node's algorithm: they give a name they don't know the generic class, if anything. */
    private static boolean known(INode node) {
        final INode algorithm = algorithm(node);
        return algorithm != null && algorithm.getClass() != Algorithm.class && !(algorithm instanceof Unknown);
    }
}
