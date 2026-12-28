package io.github.aloubyansky.cryptid.scan;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Function;

import io.github.aloubyansky.cryptid.AssetOccurrence;
import io.github.aloubyansky.cryptid.CipherSuite;
import io.github.aloubyansky.cryptid.CodeLocation;
import io.github.aloubyansky.cryptid.CryptoAsset;
import io.github.aloubyansky.cryptid.CryptoAssetProperties;
import io.github.aloubyansky.cryptid.CryptoInventory;
import io.github.aloubyansky.cryptid.model.ModeledFinding;
import io.github.aloubyansky.cryptid.model.StatedAssets;

/**
 * Collects the crypto assets of modeled findings ({@link ModeledFinding}) into an inventory,
 * converting each finding's parts into {@link CryptoAsset}s with their occurrences and links.
 *
 * <p>
 * Each finding's parts are made on their own: within a finding, algorithms of equal name are
 * one part, keeping the first's properties, so findings mustn't share them.
 */
public final class AssetCollector {

    private final CryptoInventory.Builder inventory;
    /** Asset -> location -> the classes it needs one of; none if it needs none. */
    private final Map<CryptoAsset, Map<CodeLocation, Set<String>>> served = new HashMap<>();

    /**
     * Creates a collector adding to an inventory.
     *
     * @param inventory the inventory to add the assets to
     */
    public AssetCollector(CryptoInventory.Builder inventory) {
        this.inventory = inventory;
    }

    /**
     * Adds the assets of one finding, with every occurrence a use.
     *
     * @param finding the modeled finding
     * @throws IllegalStateException if an occurrence has no code location
     */
    public void add(ModeledFinding finding) {
        add(finding, l -> AssetOccurrence.Role.USE);
    }

    /**
     * Adds the assets of one finding, with each occurrence's role.
     *
     * @param finding the modeled finding
     * @param roles what the code at a location does with the asset
     * @throws IllegalStateException if an occurrence has no code location
     */
    public void add(ModeledFinding finding, Function<CodeLocation, AssetOccurrence.Role> roles) {
        final Converted converted = new Converted(finding.assets);
        boolean linked = false;
        for (ModeledFinding.Asset c : converted.ordered) {
            final List<CryptoAsset> assets = converted.of(c);
            for (ModeledFinding.Occurrence o : c.occurrences) {
                final CodeLocation location = o.code();
                if (location == null) {
                    throw new IllegalStateException("No code location for occurrence "
                            + o.location() + "|" + (o.line() == null ? 0 : o.line()) + "|" + o.context()
                            + " of " + assets);
                }
                for (CryptoAsset asset : assets) {
                    inventory.occurrence(asset, location, roles.apply(location), o.marks());
                }
            }
            linked |= !c.dependsOn.isEmpty();
        }
        if (!linked) {
            return;
        }
        // material's links to algorithms aren't dependencies: the algorithm is in its properties
        final Map<CryptoAsset, List<CryptoAsset>> links = new TreeMap<>(BY_CONTENT);
        for (ModeledFinding.Asset from : converted.ordered) {
            if (from.dependsOn.isEmpty()) {
                continue;
            }
            final boolean material = from.kind == ModeledFinding.Kind.MATERIAL;
            for (ModeledFinding.Asset target : from.dependsOn) {
                if (material && target.kind == ModeledFinding.Kind.ALGORITHM) {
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
    }

    /**
     * Adds the assets a finding states, with every occurrence a use.
     *
     * @param finding the finding's assets
     * @throws IllegalStateException if an occurrence has no code location
     */
    public void add(StatedAssets finding) {
        add(finding, l -> AssetOccurrence.Role.USE);
    }

    /**
     * Adds the assets a finding states, with each occurrence's role.
     *
     * @param finding the finding's assets
     * @param roles what the code at a location does with the asset
     * @throws IllegalStateException if an occurrence has no code location
     */
    public void add(StatedAssets finding, Function<CodeLocation, AssetOccurrence.Role> roles) {
        final Map<StatedAssets.Asset, CryptoAsset> added = new IdentityHashMap<>();
        for (StatedAssets.Asset a : finding.assets()) {
            final CryptoAsset asset = asset(a, added);
            for (StatedAssets.Place p : a.places()) {
                final CodeLocation location = p.at().code();
                if (location == null) {
                    throw new IllegalStateException("No code location for occurrence " + p.at() + " of " + asset);
                }
                inventory.occurrence(asset, location, roles.apply(location), p.at().marks());
                // a value only the JDK's callback on a registered class reads: reported where a
                // reached use resolves to that class, unless it's there without one, said by none
                final Map<CodeLocation, Set<String>> classes = served.computeIfAbsent(asset, k -> new HashMap<>(4));
                if (p.servedClass() == null) {
                    classes.put(location, Set.of());
                } else {
                    final Set<String> there = classes.get(location);
                    if (there == null) {
                        classes.put(location, new HashSet<>(Set.of(p.servedClass())));
                    } else if (!there.isEmpty()) {
                        there.add(p.servedClass());
                    }
                }
            }
        }
        for (StatedAssets.Asset a : finding.assets()) {
            for (StatedAssets.Asset d : a.dependsOn()) {
                inventory.dependency(asset(a, added), asset(d, added));
            }
        }
    }

    /**
     * The occurrences of the assets added that only count if one of providers' classes serves a use.
     *
     * @return asset -> location -> binary class names, see {@link ArtifactScan#served()}
     */
    public Map<CryptoAsset, Map<CodeLocation, Set<String>>> served() {
        final Map<CryptoAsset, Map<CodeLocation, Set<String>>> result = new HashMap<>();
        served.forEach((asset, byLocation) -> byLocation.forEach((location, classes) -> {
            if (!classes.isEmpty()) {
                result.computeIfAbsent(asset, k -> new HashMap<>(4)).put(location, classes);
            }
        }));
        return result;
    }

    /** The inventory's asset for a stated one, whose properties name assets of the inventory too. */
    private CryptoAsset asset(StatedAssets.Asset a, Map<StatedAssets.Asset, CryptoAsset> added) {
        final CryptoAsset done = added.get(a);
        if (done != null) {
            return done;
        }
        CryptoAssetProperties properties = a.content().properties();
        if (properties instanceof CryptoAssetProperties.RelatedMaterial m && a.algorithm() != null) {
            properties = new CryptoAssetProperties.RelatedMaterial(m.type(), m.size(), asset(a.algorithm(), added), m.oid());
        } else if (properties instanceof CryptoAssetProperties.Protocol p && !a.suites().isEmpty()) {
            final List<CipherSuite> suites = new ArrayList<>(a.suites().size());
            for (StatedAssets.Suite s : a.suites()) {
                final List<CryptoAsset> algorithms = new ArrayList<>(s.algorithms().size());
                for (StatedAssets.Asset algorithm : s.algorithms()) {
                    algorithms.add(asset(algorithm, added));
                }
                suites.add(new CipherSuite(s.name(), algorithms, s.identifiers().isEmpty() ? null : s.identifiers()));
            }
            properties = new CryptoAssetProperties.Protocol(p.type(), p.version(), suites, p.oid());
        }
        final CryptoAsset asset = inventory.asset(a.content().name(), properties);
        added.put(a, asset);
        return asset;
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

    private static boolean isMaterial(ModeledFinding.Asset c) {
        return c.kind == ModeledFinding.Kind.MATERIAL;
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
        final ModeledFinding.Asset[] ordered;
        /** Material's properties but its algorithm, by part, each computed once. */
        private final Map<ModeledFinding.Asset, CryptoAssetProperties> materials = new IdentityHashMap<>();
        private final Map<ModeledFinding.Asset, List<CryptoAsset>> assets;

        Converted(List<ModeledFinding.Asset> parts) {
            final int n = parts.size();
            assets = new IdentityHashMap<>(n * 4 / 3 + 1);
            ordered = parts.toArray(new ModeledFinding.Asset[0]);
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
        List<CryptoAsset> of(ModeledFinding.Asset c) {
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
                for (ModeledFinding.Asset other : ordered) {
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
        private CryptoAssetProperties.RelatedMaterial material(ModeledFinding.Asset c) {
            return (CryptoAssetProperties.RelatedMaterial) materials.computeIfAbsent(c, r -> properties(c, this));
        }

        /**
         * The algorithms a part is linked to, in the order of their names: those it depends on, or,
         * for an IV, which depends on none, those depending on it, the ciphers it's given to.
         */
        private List<CryptoAsset> algorithms(ModeledFinding.Asset c) {
            List<CryptoAsset> result = null;
            for (ModeledFinding.Asset target : c.dependsOn) {
                if (target.kind == ModeledFinding.Kind.ALGORITHM) {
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
                for (ModeledFinding.Asset p : ordered) {
                    if (p.kind == ModeledFinding.Kind.ALGORITHM && p.dependsOn.contains(c)) {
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
        CryptoAsset one(ModeledFinding.Asset c) {
            final List<CryptoAsset> result = of(c);
            if (result.size() != 1) {
                throw new IllegalStateException("Not a single asset: " + c.name);
            }
            return result.get(0);
        }
    }

    /** A part's properties; material's algorithm is set by {@link Converted#of}. */
    private CryptoAssetProperties properties(ModeledFinding.Asset c, Converted converted) {
        switch (c.kind) {
            case ALGORITHM -> {
                return c.algorithm();
            }
            case MATERIAL -> {
                return new CryptoAssetProperties.RelatedMaterial(c.materialType, c.size, null);
            }
            case PROTOCOL -> {
                final List<CipherSuite> suites = new ArrayList<>(c.suites.size());
                for (ModeledFinding.Suite s : c.suites) {
                    final List<CryptoAsset> algorithms = new ArrayList<>(s.algorithms().size());
                    for (ModeledFinding.Asset algorithm : s.algorithms()) {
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
