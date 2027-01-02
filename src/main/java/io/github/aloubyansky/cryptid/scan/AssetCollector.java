package io.github.aloubyansky.cryptid.scan;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

import io.github.aloubyansky.cryptid.AssetOccurrence;
import io.github.aloubyansky.cryptid.CipherSuite;
import io.github.aloubyansky.cryptid.CodeLocation;
import io.github.aloubyansky.cryptid.CryptoAsset;
import io.github.aloubyansky.cryptid.CryptoAssetProperties;
import io.github.aloubyansky.cryptid.CryptoInventory;
import io.github.aloubyansky.cryptid.Limit;
import io.github.aloubyansky.cryptid.OccurrenceMarks;
import io.github.aloubyansky.cryptid.model.StatedAssets;

/**
 * Collects the assets findings state ({@link StatedAssets}) into an inventory, as {@link CryptoAsset}s
 * with their occurrences and dependencies.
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
     * Adds the assets a finding states, with every occurrence a use.
     *
     * @param finding the finding's assets
     * @throws IllegalStateException if an occurrence has no code location
     */
    public void add(StatedAssets finding) {
        add(finding, l -> AssetOccurrence.Role.USE, Set.of());
    }

    /**
     * Adds the assets a finding states, with each occurrence's role.
     *
     * @param finding the finding's assets
     * @param roles what the code at a location does with the asset
     * @param limits the limits reached while finding it
     * @throws IllegalStateException if an occurrence has no code location
     */
    public void add(StatedAssets finding, Function<CodeLocation, AssetOccurrence.Role> roles, Set<Limit> limits) {
        final Map<StatedAssets.Asset, CryptoAsset> added = new IdentityHashMap<>();
        final OccurrenceMarks limited = OccurrenceMarks
                .limited(finding.limited() ? List.of(Limit.ALTERNATIVES_PER_OBJECT) : List.of())
                .merge(OccurrenceMarks.limited(limits));
        for (StatedAssets.Asset a : finding.assets()) {
            final CryptoAsset asset = asset(a, added);
            for (StatedAssets.Place p : a.places()) {
                final CodeLocation location = p.at().code();
                if (location == null) {
                    throw new IllegalStateException("No code location for occurrence " + p.at() + " of " + asset);
                }
                inventory.occurrence(asset, location, roles.apply(location), p.at().marks().merge(limited));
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
            properties = new CryptoAssetProperties.RelatedMaterial(m.type(), m.size(), m.format(),
                    asset(a.algorithm(), added), m.oid());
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
}
