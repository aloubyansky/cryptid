package io.github.aloubyansky.cryptid.scan;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Function;

import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyWrap;
import com.ibm.mapper.utils.DetectionLocation;

import io.github.aloubyansky.cryptid.AssetOccurrence;
import io.github.aloubyansky.cryptid.CipherSuite;
import io.github.aloubyansky.cryptid.CodeLocation;
import io.github.aloubyansky.cryptid.CryptoAsset;
import io.github.aloubyansky.cryptid.CryptoAssetProperties;
import io.github.aloubyansky.cryptid.CryptoInventory;
import io.github.aloubyansky.cryptid.OccurrenceMarks;
import io.github.aloubyansky.cryptid.model.CryptoAssetModeler;
import io.github.aloubyansky.cryptid.spec.CryptographyDefs;

/**
 * Collects the crypto assets of findings into an inventory: makes each finding's model nodes its
 * parts ({@link FindingParts}), as sonar-cryptography's output made components of them, and converts
 * the parts into {@link CryptoAsset}s, with their occurrences mapped back to the code.
 *
 * <p>
 * Each finding's parts are made on their own: within a finding, algorithms of equal name are
 * one part, keeping the first's properties, so findings mustn't share them.
 */
public final class AssetCollector {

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
     *        CryptoAssetModeler#locationKey}
     * @throws IllegalStateException if the output has a property the model doesn't carry, or an
     *         occurrence without a code location
     */
    public void add(List<INode> nodes, Map<String, CodeLocation> locations) {
        add(nodes, locations, Map.of(), l -> AssetOccurrence.Role.USE);
    }

    /**
     * Adds the assets of one finding, with each occurrence's role.
     *
     * @param nodes the finding's model nodes
     * @param locations the code locations of the nodes' detection locations, by {@link
     *        CryptoAssetModeler#locationKey}
     * @param marks the marks of the values the nodes were made of, by their detection location,
     *        the object, see {@link CryptoAssetModeler#process}
     * @param roles what the code at a location does with the asset
     * @throws IllegalStateException if the output has a property the model doesn't carry, or an
     *         occurrence without a code location
     */
    public void add(List<INode> nodes, Map<String, CodeLocation> locations, Map<DetectionLocation, OccurrenceMarks> marks,
            Function<CodeLocation, AssetOccurrence.Role> roles) {
        final FindingParts parts = FindingParts.of(nodes, marks);
        keyWraps = keyWraps(nodes, null);
        final Converted converted = new Converted(parts.parts);
        boolean linked = false;
        for (FindingParts.Part c : converted.ordered) {
            final List<CryptoAsset> assets = converted.of(c);
            for (FindingParts.Site o : c.sites) {
                final String key = CryptoAssetModeler.locationKey(o.location(), o.line() == null ? 0 : o.line(), o.context());
                final CodeLocation location = locations.get(key);
                if (location == null) {
                    throw new IllegalStateException("No code location for occurrence " + key + " of " + assets);
                }
                for (CryptoAsset asset : assets) {
                    inventory.occurrence(asset, location, roles.apply(location), o.marks());
                }
            }
            linked |= !c.dependsOn.isEmpty();
        }
        if (!linked) {
            keyWraps = null;
            return;
        }
        // material's links to algorithms aren't dependencies: the algorithm is in its properties
        final Map<CryptoAsset, List<CryptoAsset>> links = new TreeMap<>(BY_CONTENT);
        for (FindingParts.Part from : converted.ordered) {
            if (from.dependsOn.isEmpty()) {
                continue;
            }
            final boolean material = from.kind == FindingParts.Kind.MATERIAL;
            for (FindingParts.Part target : from.dependsOn) {
                if (material && target.kind == FindingParts.Kind.ALGORITHM) {
                    continue;
                }
                final List<CryptoAsset> targets = converted.of(target);
                for (CryptoAsset f : converted.of(from)) {
                    links.computeIfAbsent(f, k -> new ArrayList<>(from.dependsOn.size())).addAll(targets);
                }
            }
        }
        links.forEach((from, targets) -> {
            targets.sort(BY_CONTENT);
            targets.forEach(target -> inventory.dependency(from, target));
        });
        keyWraps = null;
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
    private static final Comparator<CryptoAssetProperties.MaterialType> BY_TYPE = Comparator
            .nullsFirst(Comparator.naturalOrder());
    private static final Comparator<Integer> BY_SIZE = Comparator.nullsFirst(Comparator.naturalOrder());

    /** What material for no known algorithm is for. */
    private static final List<CryptoAsset> NO_ALGORITHM = Collections.singletonList(null);

    private static boolean isMaterial(FindingParts.Part c) {
        return c.kind == FindingParts.Kind.MATERIAL;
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

    /** The assets of one finding's parts, converted on first use. */
    private final class Converted {

        /** The parts in the order of their names. */
        final FindingParts.Part[] ordered;
        /** Material's properties but its algorithm, by part, each computed once. */
        private final Map<FindingParts.Part, CryptoAssetProperties> materials = new IdentityHashMap<>();
        private final Map<FindingParts.Part, List<CryptoAsset>> assets;

        Converted(List<FindingParts.Part> parts) {
            final int n = parts.size();
            assets = new IdentityHashMap<>(n * 4 / 3 + 1);
            ordered = parts.toArray(new FindingParts.Part[0]);
            // material of equal name keeps the order made, so that assets are created in the same order in every run
            Arrays.sort(ordered, Comparator.comparing(c -> c.name));
        }

        /**
         * The assets of a component: one, except for material linked to several algorithms none
         * of which is the most specific, which is one material per algorithm.
         *
         * <p>
         * A finding may hold one key as several components of equal name and properties, one
         * per algorithm, e.g. a key pair generator for EC initialized with a curve as a key for
         * {@code EC} and one for {@code EC-secp256r1}: when one of their algorithms extends all the
         * others', they're one material, for that algorithm. Each material is compared with the
         * finding's others, by their cached names first: a finding has a handful of components, so
         * an index by name would cost more than it saves.
         */
        List<CryptoAsset> of(FindingParts.Part c) {
            final List<CryptoAsset> done = assets.get(c);
            if (done != null) {
                return done;
            }
            final String name = c.name;
            final List<CryptoAsset> result;
            if (isMaterial(c)) {
                final CryptoAssetProperties.RelatedMaterial m = material(c);
                final List<CryptoAsset> own = algorithms(c);
                List<CryptoAsset> chosen = materialAlgorithms(own);
                List<CryptoAsset> ofSame = null;
                for (FindingParts.Part other : ordered) {
                    if (other == c || !isMaterial(other) || !name.equals(other.name) || !m.equals(material(other))) {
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
                if (chosen == NO_ALGORITHM && m.type() == CryptoAssetProperties.MaterialType.INITIALIZATION_VECTOR
                        && m.size() == null) {
                    // an IV of unknown length for no known algorithm, e.g. in a finding whose cipher
                    // name comes from callers, each of whom is a finding with the IV for its cipher
                    result = List.of();
                } else if (chosen.size() == 1) {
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
            assets.put(c, result);
            return result;
        }

        private CryptoAsset materialAsset(String name, CryptoAssetProperties.RelatedMaterial m, CryptoAsset algorithm) {
            return inventory.asset(name, algorithm == null ? m
                    : new CryptoAssetProperties.RelatedMaterial(m.type(), m.size(), algorithm, m.oid()));
        }

        /** Material's properties but its algorithm, converted once. */
        private CryptoAssetProperties.RelatedMaterial material(FindingParts.Part c) {
            return (CryptoAssetProperties.RelatedMaterial) materials.computeIfAbsent(c, r -> properties(c, this));
        }

        /**
         * The algorithms a part is linked to, in the order of their names: those it depends on, or,
         * for an IV, which depends on none, those depending on it, the ciphers it's given to.
         */
        private List<CryptoAsset> algorithms(FindingParts.Part c) {
            List<CryptoAsset> result = null;
            for (FindingParts.Part target : c.dependsOn) {
                if (target.kind == FindingParts.Kind.ALGORITHM) {
                    final CryptoAsset algorithm = one(target);
                    if (result == null) {
                        result = new ArrayList<>(c.dependsOn.size());
                    } else if (result.contains(algorithm)) {
                        continue;
                    }
                    result.add(algorithm);
                }
            }
            if (result == null && c.materialType == CryptoAssetProperties.MaterialType.INITIALIZATION_VECTOR) {
                for (FindingParts.Part p : ordered) {
                    if (p.kind == FindingParts.Kind.ALGORITHM && p.dependsOn.contains(c)) {
                        final CryptoAsset algorithm = one(p);
                        if (result == null) {
                            result = new ArrayList<>(2);
                        } else if (result.contains(algorithm)) {
                            continue;
                        }
                        result.add(algorithm);
                    }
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

        /** The asset of a part that converts to one, an algorithm or a protocol. */
        CryptoAsset one(FindingParts.Part c) {
            final List<CryptoAsset> result = of(c);
            if (result.size() != 1) {
                throw new IllegalStateException("Not a single asset: " + c.name);
            }
            return result.get(0);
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
     * A part's primitive: sonar-cryptography's, with {@code other} made {@code key-wrap} for a key
     * wrap, and {@code other} or {@code unknown} the one CycloneDX's registry gives the name, if its
     * variants agree on one, e.g. {@code kdf} for {@code PBKDF2}. A specific primitive stays: the
     * registry's patterns are narrower than the uses, e.g. CAST5 in GCM is {@code ae}.
     */
    private CryptoAssetProperties.Primitive primitive(FindingParts.Part c) {
        final CryptoAssetProperties.Primitive p = c.primitive;
        if (p == CryptoAssetProperties.Primitive.OTHER && keyWraps != null && keyWraps.contains(c.name)) {
            return CryptoAssetProperties.Primitive.KEY_WRAP;
        }
        if (p == CryptoAssetProperties.Primitive.OTHER || p == CryptoAssetProperties.Primitive.UNKNOWN) {
            final Optional<String> registered = CryptographyDefs.get().primitive(c.name);
            if (registered.isPresent()) {
                return CryptoAssetProperties.Primitive.valueOf(registered.get().toUpperCase(Locale.ROOT).replace('-', '_'));
            }
        }
        return p;
    }

    /** A part's properties; material's algorithm is set by {@link Converted#of}. */
    private CryptoAssetProperties properties(FindingParts.Part c, Converted converted) {
        switch (c.kind) {
            case ALGORITHM -> {
                return new CryptoAssetProperties.Algorithm(primitive(c), c.parameterSet, c.curve, c.mode, c.padding,
                        new LinkedHashSet<>(c.functions), c.oid);
            }
            case MATERIAL -> {
                return new CryptoAssetProperties.RelatedMaterial(c.materialType, c.size, null);
            }
            case PROTOCOL -> {
                final List<CipherSuite> suites = new ArrayList<>(c.suites.size());
                for (FindingParts.Suite s : c.suites) {
                    final List<CryptoAsset> algorithms = new ArrayList<>(s.algorithms().size());
                    for (FindingParts.Part algorithm : s.algorithms()) {
                        algorithms.add(converted.one(algorithm));
                    }
                    suites.add(new CipherSuite(s.name(), algorithms, s.identifiers().isEmpty() ? null : s.identifiers()));
                }
                return new CryptoAssetProperties.Protocol(c.protocolType, c.version, suites, null);
            }
            default -> throw new IllegalStateException("Unsupported part " + c.kind + ": " + c.name);
        }
    }
}
