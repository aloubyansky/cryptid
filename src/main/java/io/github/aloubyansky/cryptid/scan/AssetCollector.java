package io.github.aloubyansky.cryptid.scan;

import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyWrap;
import com.ibm.output.cyclondx.CBOMOutputFile;
import io.github.aloubyansky.cryptid.AssetOccurrence;
import io.github.aloubyansky.cryptid.CipherSuite;
import io.github.aloubyansky.cryptid.CodeLocation;
import io.github.aloubyansky.cryptid.CryptoAsset;
import io.github.aloubyansky.cryptid.CryptoAssetProperties;
import io.github.aloubyansky.cryptid.CryptoInventory;
import io.github.aloubyansky.cryptid.cyclonedx.CryptographyDefs;
import io.github.aloubyansky.cryptid.model.CryptoAssetModeler;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Function;
import java.util.regex.Pattern;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Dependency;
import org.cyclonedx.model.component.crypto.AlgorithmProperties;
import org.cyclonedx.model.component.crypto.CryptoProperties;
import org.cyclonedx.model.component.crypto.ProtocolProperties;
import org.cyclonedx.model.component.crypto.RelatedCryptoMaterialProperties;
import org.cyclonedx.model.component.crypto.enums.AssetType;
import org.cyclonedx.model.component.crypto.enums.CryptoFunction;
import org.cyclonedx.model.component.evidence.Occurrence;

/**
 * Collects the crypto assets of findings into an inventory: renders each finding's model nodes
 * with sonar-cryptography's {@link CBOMOutputFile}, and converts the components into {@link
 * CryptoAsset}s, with their occurrences mapped back to the code.
 *
 * <p>This is the only place that sees sonar-cryptography's output, and its random bom-refs and
 * the UUIDs it puts into names. Each finding goes through an output of its own, because {@link
 * CBOMOutputFile} identifies assets by name alone: a second asset of the same name would only add
 * its occurrences to the first and lose its properties.
 *
 * <p>The conversion is checked to be lossless: a component with a property the model doesn't
 * carry fails it, rather than lose the property.
 */
public final class AssetCollector {

    /** The random UUID sonar-cryptography's output appends to names of related material, e.g. {@code key@<uuid>}. */
    private static final Pattern NAME_UUID =
            Pattern.compile("@[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$");

    private final CryptoInventory.Builder inventory;
    /**
     * The names of the key wraps among the nodes of the finding being added, {@code null} if none:
     * sonar-cryptography's output, written before CycloneDX 1.7, gives them the primitive {@code
     * other}, which they get {@code key-wrap} for instead.
     */
    private Set<String> keyWraps;

    /**
     * Creates a collector adding to an inventory.
     *
     * @param inventory the inventory to add the assets to
     */
    public AssetCollector(CryptoInventory.Builder inventory) {
        this.inventory = inventory;
    }

    /**
     * Adds the assets of one finding.
     *
     * @param nodes the finding's model nodes
     * @param locations the code locations of the nodes' detection locations, by {@link
     *     CryptoAssetModeler#locationKey}
     * @throws IllegalStateException if the output has a property the model doesn't carry, or an
     *     occurrence without a code location
     */
    public void add(List<INode> nodes, Map<String, CodeLocation> locations) {
        add(nodes, locations, l -> AssetOccurrence.Role.USE);
    }

    /**
     * Adds the assets of one finding, with each occurrence's role.
     *
     * @param nodes the finding's model nodes
     * @param locations the code locations of the nodes' detection locations, by {@link
     *     CryptoAssetModeler#locationKey}
     * @param roles what the code at a location does with the asset
     * @throws IllegalStateException if the output has a property the model doesn't carry, or an
     *     occurrence without a code location
     */
    public void add(List<INode> nodes, Map<String, CodeLocation> locations, Function<CodeLocation, AssetOccurrence.Role> roles) {
        final CBOMOutputFile output = new CBOMOutputFile();
        output.add(nodes);
        keyWraps = keyWraps(nodes, null);
        final Bom part = output.getBom();
        final List<Component> components = part.getComponents() == null ? List.of() : part.getComponents();
        final Map<String, Dependency> linked = linked(part.getDependencies());
        final Converted converted = new Converted(components, linked);
        for (Component c : converted.ordered) {
            final List<CryptoAsset> assets = converted.of(c);
            if (c.getEvidence() != null && c.getEvidence().getOccurrences() != null) {
                for (Occurrence o : c.getEvidence().getOccurrences()) {
                    final String key = CryptoAssetModeler.locationKey(
                            o.getLocation(), o.getLine() == null ? 0 : o.getLine(), o.getAdditionalContext());
                    final CodeLocation location = locations.get(key);
                    if (location == null) {
                        throw new IllegalStateException("No code location for occurrence " + key + " of " + assets);
                    }
                    for (CryptoAsset asset : assets) {
                        inventory.occurrence(asset, location, roles.apply(location));
                    }
                }
            }
        }
        if (linked.isEmpty()) {
            keyWraps = null;
            return;
        }
        // dependencies come in the order of the random bom-refs too: link them by content. Material's
        // links to algorithms aren't dependencies: the algorithm is in its properties
        final Map<CryptoAsset, List<CryptoAsset>> links = new TreeMap<>(BY_CONTENT);
        for (Dependency d : linked.values()) {
            final Component from = converted.byRef.get(d.getRef());
            if (from == null) {
                continue;
            }
            final boolean material = isMaterial(from);
            for (Dependency to : d.getDependencies()) {
                final Component target = converted.byRef.get(to.getRef());
                if (target == null || material && isAlgorithm(target)) {
                    continue;
                }
                final List<CryptoAsset> targets = converted.of(target);
                for (CryptoAsset f : converted.of(from)) {
                    links.computeIfAbsent(f, k -> new ArrayList<>(d.getDependencies().size())).addAll(targets);
                }
            }
        }
        links.forEach((from, targets) -> {
            targets.sort(BY_CONTENT);
            targets.forEach(target -> inventory.dependency(from, target));
        });
        keyWraps = null;
    }

    /**
     * The dependency entries with targets, by ref. Entries of one ref are merged, as two lists of
     * links from one component: a new entry is made only then.
     *
     * @param dependencies a finding's entries, {@code null} if none
     * @return the entries by ref
     */
    static Map<String, Dependency> linked(List<Dependency> dependencies) {
        if (dependencies == null || dependencies.isEmpty()) {
            return Map.of();
        }
        final Map<String, Dependency> linked = new HashMap<>(dependencies.size() * 4 / 3 + 1);
        for (Dependency d : dependencies) {
            if (d.getDependencies() == null || d.getDependencies().isEmpty()) {
                continue;
            }
            final Dependency before = linked.putIfAbsent(d.getRef(), d);
            if (before != null) {
                final List<Dependency> targets = new ArrayList<>(before.getDependencies().size() + d.getDependencies().size());
                targets.addAll(before.getDependencies());
                targets.addAll(d.getDependencies());
                final Dependency merged = new Dependency(d.getRef());
                merged.setDependencies(targets);
                linked.put(d.getRef(), merged);
            }
        }
        return linked;
    }

    /** Assets in the order {@link #compareContent} gives. */
    private static final Comparator<CryptoAsset> BY_CONTENT = AssetCollector::compareContent;

    /**
     * Orders assets by name, material of equal name by its algorithm's name, type and size, and
     * only what's still equal by its whole content. Material keeps sonar-cryptography's names, e.g.
     * {@code secret-key}, so a finding's keys are equal in name: the fields, unlike the content's
     * string, compare without allocating.
     */
    private static int compareContent(CryptoAsset a, CryptoAsset b) {
        if (a == b) {
            return 0;
        }
        int c = a.name().compareTo(b.name());
        if (c != 0) {
            return c;
        }
        if (a.properties() instanceof CryptoAssetProperties.RelatedMaterial ma
                && b.properties() instanceof CryptoAssetProperties.RelatedMaterial mb) {
            c = ALGORITHM_BY_NAME.compare(ma.algorithm(), mb.algorithm());
            if (c == 0) {
                c = BY_TYPE.compare(ma.type(), mb.type());
            }
            if (c == 0) {
                c = BY_SIZE.compare(ma.size(), mb.size());
            }
            if (c != 0) {
                return c;
            }
        }
        return a.toString().compareTo(b.toString());
    }

    private static final Comparator<CryptoAsset> BY_NAME = Comparator.comparing(CryptoAsset::name);
    private static final Comparator<CryptoAsset> ALGORITHM_BY_NAME = Comparator.nullsFirst(BY_NAME);
    private static final Comparator<CryptoAssetProperties.MaterialType> BY_TYPE = Comparator.nullsFirst(Comparator.naturalOrder());
    private static final Comparator<Integer> BY_SIZE = Comparator.nullsFirst(Comparator.naturalOrder());

    /** What material for no known algorithm is for. */
    private static final List<CryptoAsset> NO_ALGORITHM = Collections.singletonList(null);

    /** A component's name without the UUID sonar-cryptography appends to material's. */
    private static String baseName(Component c) {
        final String name = c.getName();
        if (name == null) {
            return "";
        }
        // "@" and a UUID are 37 characters: check for the "@" before matching
        final int at = name.length() - 37;
        return at >= 0 && name.charAt(at) == '@' && NAME_UUID.matcher(name).find() ? name.substring(0, at) : name;
    }

    private static boolean isMaterial(Component c) {
        return c.getCryptoProperties() != null && c.getCryptoProperties().getAssetType() == AssetType.RELATED_CRYPTO_MATERIAL;
    }

    private static boolean isAlgorithm(Component c) {
        return c.getCryptoProperties() != null && c.getCryptoProperties().getAssetType() == AssetType.ALGORITHM;
    }

    /**
     * The algorithms material is for, of those a finding links it to: the one whose name extends
     * all the others', as {@code EC-secp384r1} extends {@code EC}; else each of them, for one
     * material each, since nothing says which it is.
     *
     * @param algorithms the linked algorithms, in the order of their names
     * @return the algorithms to make material for; a list holding {@code null} if there are none
     */
    static List<CryptoAsset> materialAlgorithms(List<CryptoAsset> algorithms) {
        if (algorithms.isEmpty()) {
            return NO_ALGORITHM;
        }
        if (algorithms.size() == 1) {
            return algorithms;
        }
        for (CryptoAsset candidate : algorithms) {
            boolean extendsAll = true;
            for (CryptoAsset other : algorithms) {
                if (other != candidate && !extendsName(candidate.name(), other.name())) {
                    extendsAll = false;
                    break;
                }
            }
            if (extendsAll) {
                return List.of(candidate);
            }
        }
        return algorithms;
    }

    /** Whether a name extends another, e.g. {@code EC-secp384r1} extends {@code EC}. */
    private static boolean extendsName(String name, String other) {
        return name.length() > other.length() + 1 && name.charAt(other.length()) == '-' && name.startsWith(other);
    }

    /** The assets of one finding's components, converted on first use. */
    private final class Converted {

        /** The components by bom-ref. */
        final Map<String, Component> byRef;
        /** The components in the order of their names. */
        final Component[] ordered;
        private final Map<String, Dependency> linked;
        /** The components' names without a UUID, by bom-ref, each computed once. */
        private final Map<String, String> names;
        /** Material's properties but its algorithm, by bom-ref, each computed once. */
        private final Map<String, CryptoAssetProperties> materials = new HashMap<>();
        private final Map<String, List<CryptoAsset>> assets;

        Converted(List<Component> components, Map<String, Dependency> linked) {
            this.linked = linked;
            final int n = components.size();
            byRef = new HashMap<>(n * 4 / 3 + 1);
            names = new HashMap<>(n * 4 / 3 + 1);
            assets = new HashMap<>(n * 4 / 3 + 1);
            ordered = components.toArray(new Component[0]);
            for (Component c : ordered) {
                byRef.put(c.getBomRef(), c);
                names.put(c.getBomRef(), baseName(c));
            }
            // sonar-cryptography's output orders components by a hash of their random bom-refs: order
            // them by name, unique within one output, so that assets are created in the same order in
            // every run
            Arrays.sort(ordered, Comparator.comparing(c -> names.get(c.getBomRef())));
        }

        /**
         * The assets of a component: one, except for material linked to several algorithms none
         * of which is the most specific, which is one material per algorithm.
         *
         * <p>A finding may hold one key as several components of equal name and properties, one
         * per algorithm, e.g. a key pair generator for EC initialized with a curve as a key for
         * {@code EC} and one for {@code EC-secp256r1}: when one of their algorithms extends all the
         * others', they're one material, for that algorithm. Each material is compared with the
         * finding's others, by their cached names first: a finding has a handful of components, so
         * an index by name would cost more than it saves.
         */
        List<CryptoAsset> of(Component c) {
            final List<CryptoAsset> done = assets.get(c.getBomRef());
            if (done != null) {
                return done;
            }
            final String name = names.get(c.getBomRef());
            final List<CryptoAsset> result;
            if (isMaterial(c)) {
                final CryptoAssetProperties.RelatedMaterial m = material(c);
                final List<CryptoAsset> own = algorithms(c);
                List<CryptoAsset> chosen = materialAlgorithms(own);
                List<CryptoAsset> ofSame = null;
                for (Component other : ordered) {
                    if (other == c || !isMaterial(other) || !name.equals(names.get(other.getBomRef())) || !m.equals(material(other))) {
                        continue;
                    }
                    for (CryptoAsset a : algorithms(other)) {
                        if (!(ofSame == null ? own : ofSame).contains(a)) {
                            if (ofSame == null) {
                                ofSame = new ArrayList<>(own.size() + 2);
                                ofSame.addAll(own);
                            }
                            ofSame.add(a);
                        }
                    }
                }
                if (ofSame != null) {
                    ofSame.sort(BY_NAME);
                    final List<CryptoAsset> together = materialAlgorithms(ofSame);
                    if (together.size() == 1) {
                        chosen = together;
                    }
                }
                if (chosen.size() == 1) {
                    result = List.of(materialAsset(name, m, chosen.get(0)));
                } else {
                    final CryptoAsset[] each = new CryptoAsset[chosen.size()];
                    for (int i = 0; i < each.length; i++) {
                        each[i] = materialAsset(name, m, chosen.get(i));
                    }
                    result = List.of(each);
                }
            } else {
                result = List.of(inventory.asset(name, properties(c, this)));
            }
            assets.put(c.getBomRef(), result);
            return result;
        }

        private CryptoAsset materialAsset(String name, CryptoAssetProperties.RelatedMaterial m, CryptoAsset algorithm) {
            return inventory.asset(name, algorithm == null ? m
                    : new CryptoAssetProperties.RelatedMaterial(m.type(), m.size(), algorithm, m.oid()));
        }

        /** Material's properties but its algorithm, converted once. */
        private CryptoAssetProperties.RelatedMaterial material(Component c) {
            return (CryptoAssetProperties.RelatedMaterial) materials.computeIfAbsent(c.getBomRef(), r -> properties(c, this));
        }

        /** The algorithms a component is linked to, in the order of their names. */
        private List<CryptoAsset> algorithms(Component c) {
            final Dependency d = linked.get(c.getBomRef());
            if (d == null) {
                return List.of();
            }
            List<CryptoAsset> result = null;
            for (Dependency to : d.getDependencies()) {
                final Component target = byRef.get(to.getRef());
                if (target != null && isAlgorithm(target)) {
                    final CryptoAsset algorithm = one(target);
                    if (result == null) {
                        result = new ArrayList<>(d.getDependencies().size());
                    } else if (result.contains(algorithm)) {
                        // linked twice, e.g. by merged entries
                        continue;
                    }
                    result.add(algorithm);
                }
            }
            if (result == null) {
                return List.of();
            }
            if (result.size() > 1) {
                result.sort(BY_NAME);
            }
            return result;
        }

        /** The asset of a component that converts to one, an algorithm or a protocol. */
        CryptoAsset one(Component c) {
            final List<CryptoAsset> result = of(c);
            if (result.size() != 1) {
                throw new IllegalStateException("Not a single asset: " + c.getName());
            }
            return result.get(0);
        }

        Component component(String ref) {
            return byRef.get(ref);
        }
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

    /**
     * A component's primitive: sonar-cryptography's, with {@code other} made {@code key-wrap} for a
     * key wrap, and {@code other} or {@code unknown} the one CycloneDX's registry gives the name, if
     * its variants agree on one, e.g. {@code kdf} for {@code PBKDF2}. A specific primitive stays:
     * the registry's patterns are narrower than the uses, e.g. CAST5 in GCM is {@code ae}.
     */
    private CryptoAssetProperties.Primitive primitive(Component c, AlgorithmProperties a) {
        final CryptoAssetProperties.Primitive p = a.getPrimitive() == null ? null
                : CryptoAssetProperties.Primitive.valueOf(a.getPrimitive().name());
        if (p == CryptoAssetProperties.Primitive.OTHER && keyWraps != null && keyWraps.contains(c.getName())) {
            return CryptoAssetProperties.Primitive.KEY_WRAP;
        }
        if (p == CryptoAssetProperties.Primitive.OTHER || p == CryptoAssetProperties.Primitive.UNKNOWN) {
            final Optional<String> registered = CryptographyDefs.get().primitive(c.getName());
            if (registered.isPresent()) {
                return CryptoAssetProperties.Primitive.valueOf(registered.get().toUpperCase(Locale.ROOT).replace('-', '_'));
            }
        }
        return p;
    }

    /** A component's properties; material's algorithm is set by {@link Converted#of}. */
    private CryptoAssetProperties properties(Component c, Converted converted) {
        final CryptoProperties p = c.getCryptoProperties();
        if (p == null || p.getAssetType() == null) {
            throw new IllegalStateException("No crypto properties: " + c.getName());
        }
        unsupported(c, "certificateProperties", p.getCertificateProperties());
        switch (p.getAssetType()) {
            case ALGORITHM -> {
                final AlgorithmProperties a = p.getAlgorithmProperties();
                if (a == null) {
                    return new CryptoAssetProperties.Algorithm(null, null, null, null, null, null, p.getOid());
                }
                unsupported(c, "executionEnvironment", a.getExecutionEnvironment());
                unsupported(c, "implementationPlatform", a.getImplementationPlatform());
                unsupported(c, "certificationLevel", a.getCertificationLevel());
                unsupported(c, "classicalSecurityLevel", a.getClassicalSecurityLevel());
                unsupported(c, "nistQuantumSecurityLevel", a.getNistQuantumSecurityLevel());
                final Set<CryptoAssetProperties.CryptoFunction> functions = new LinkedHashSet<>();
                if (a.getCryptoFunctions() != null) {
                    for (CryptoFunction f : a.getCryptoFunctions()) {
                        functions.add(CryptoAssetProperties.CryptoFunction.valueOf(f.name()));
                    }
                }
                return new CryptoAssetProperties.Algorithm(
                        primitive(c, a),
                        a.getParameterSetIdentifier(),
                        a.getCurve(),
                        a.getMode() == null ? null : CryptoAssetProperties.Mode.valueOf(a.getMode().name()),
                        a.getPadding() == null ? null : CryptoAssetProperties.Padding.valueOf(a.getPadding().name()),
                        functions,
                        p.getOid());
            }
            case RELATED_CRYPTO_MATERIAL -> {
                final RelatedCryptoMaterialProperties m = p.getRelatedCryptoMaterialProperties();
                if (m == null) {
                    return new CryptoAssetProperties.RelatedMaterial(null, null, p.getOid());
                }
                unsupported(c, "id", m.getId());
                unsupported(c, "state", m.getState());
                unsupported(c, "algorithmRef", m.getAlgorithmRef());
                unsupported(c, "creationDate", m.getCreationDate());
                unsupported(c, "activationDate", m.getActivationDate());
                unsupported(c, "updateDate", m.getUpdateDate());
                unsupported(c, "expirationDate", m.getExpirationDate());
                unsupported(c, "value", m.getValue());
                unsupported(c, "format", m.getFormat());
                unsupported(c, "securedBy", m.getSecuredBy());
                return new CryptoAssetProperties.RelatedMaterial(
                        m.getType() == null ? null : CryptoAssetProperties.MaterialType.valueOf(m.getType().name()),
                        m.getSize(),
                        p.getOid());
            }
            case PROTOCOL -> {
                final ProtocolProperties pr = p.getProtocolProperties();
                if (pr == null) {
                    return new CryptoAssetProperties.Protocol(null, null, null, p.getOid());
                }
                unsupported(c, "ikev2TransformTypes", pr.getIkev2TransformTypes());
                unsupported(c, "cryptoRefArray", pr.getCryptoRefArray());
                final List<CipherSuite> suites = new ArrayList<>();
                if (pr.getCipherSuites() != null) {
                    for (org.cyclonedx.model.component.crypto.CipherSuite s : pr.getCipherSuites()) {
                        final List<CryptoAsset> algorithms = new ArrayList<>();
                        for (String ref : s.getAlgorithms() == null ? List.<String>of() : s.getAlgorithms()) {
                            final Component algorithm = converted.component(ref);
                            if (algorithm == null) {
                                throw new IllegalStateException("Cipher suite " + s.getName() + " refers to a missing asset " + ref);
                            }
                            algorithms.add(converted.one(algorithm));
                        }
                        suites.add(new CipherSuite(s.getName(), algorithms, s.getIdentifiers()));
                    }
                }
                return new CryptoAssetProperties.Protocol(
                        pr.getType() == null ? null : CryptoAssetProperties.ProtocolType.valueOf(pr.getType().name()),
                        pr.getVersion(),
                        suites,
                        p.getOid());
            }
            default -> throw new IllegalStateException("Unsupported asset type " + p.getAssetType() + ": " + c.getName());
        }
    }

    /** Fails on a property the model doesn't carry. */
    private static void unsupported(Component c, String property, Object value) {
        if (value != null && !(value instanceof List<?> l && l.isEmpty())) {
            throw new IllegalStateException("Unsupported property " + property + " of " + c.getName() + ": " + value);
        }
    }
}
