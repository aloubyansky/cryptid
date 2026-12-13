package io.github.aloubyansky.cryptid;

import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Predicate;

/**
 * The crypto assets found in a set of artifacts, which a CBOM is written from, with the entry
 * points of the application they belong to.
 */
public final class CryptoInventory {

    private final List<ArtifactAnalysis> artifacts;
    private final List<CryptoAsset> assets;
    private final List<EntryPoint> entryPoints;
    private final String providerJdk;

    private CryptoInventory(List<ArtifactAnalysis> artifacts, List<CryptoAsset> assets, List<EntryPoint> entryPoints,
            String providerJdk) {
        this.artifacts = List.copyOf(artifacts);
        this.assets = List.copyOf(assets);
        this.entryPoints = List.copyOf(entryPoints);
        this.providerJdk = providerJdk;
    }

    /**
     * What analyzing each artifact amounted to.
     *
     * @return one analysis per artifact, in the order of the input
     */
    public List<ArtifactAnalysis> artifacts() {
        return artifacts;
    }

    /**
     * The assets found.
     *
     * @return the assets, one per content, each with its occurrences in all artifacts
     */
    public List<CryptoAsset> assets() {
        return assets;
    }

    /**
     * The application's entry points: those supplied with the input, and those detected.
     *
     * @return the entry points; empty if none were supplied or detected
     */
    public List<EntryPoint> entryPoints() {
        return entryPoints;
    }

    /**
     * The JDK whose providers provider resolution consulted for the uses that name no provider.
     *
     * @return its vendor and version, e.g. {@code Oracle Corporation 21.0.2+13-58}; empty if the
     *     JDK's providers weren't consulted, e.g. when the reached code inserts a provider first
     */
    public Optional<String> providerJdk() {
        return Optional.ofNullable(providerJdk);
    }

    /**
     * Starts an inventory.
     *
     * @return an empty builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Builds an inventory: creates assets, merging those of equal content, and records their
     * occurrences and dependencies, and the entry points. It is for producers of inventories, such
     * as the analysis itself; users of an inventory don't need it. Not thread-safe; a builder is
     * used once.
     */
    public static final class Builder {

        private final List<ArtifactAnalysis> artifacts = new ArrayList<>();
        private final List<EntryPoint> entryPoints = new ArrayList<>();
        private Function<CodeLocation, AssetOccurrence.Reach> reachability;
        private Function<CodeLocation, List<String>> availability;
        private Predicate<CodeLocation> openValues;
        private Function<CodeLocation, List<String>> unresolved;
        private String providerJdk;
        private final Map<CryptoAsset, CryptoAsset> assets = new LinkedHashMap<>();
        private boolean built;

        private Builder() {}

        /**
         * Returns the asset of a content, creating it on first use.
         *
         * @param name the asset's name
         * @param properties its properties; a protocol's cipher suites, and material's algorithm,
         *     must be assets of this builder
         * @return the asset of this builder with that content
         */
        public CryptoAsset asset(String name, CryptoAssetProperties properties) {
            check();
            final CryptoAsset candidate = new CryptoAsset(name, properties);
            final CryptoAsset existing = assets.putIfAbsent(candidate, candidate);
            return existing == null ? candidate : existing;
        }

        /**
         * Records an occurrence of an asset, as a use; one already recorded is ignored.
         *
         * @param asset an asset of this builder
         * @param location where it occurs
         * @return this builder
         */
        public Builder occurrence(CryptoAsset asset, CodeLocation location) {
            return occurrence(asset, location, AssetOccurrence.Role.USE);
        }

        /**
         * Records an occurrence of an asset with its role; one already recorded at the location is
         * ignored.
         *
         * @param asset an asset of this builder
         * @param location where it occurs
         * @param role what the code there does with it
         * @return this builder
         */
        public Builder occurrence(CryptoAsset asset, CodeLocation location, AssetOccurrence.Role role) {
            own(asset).addOccurrence(new AssetOccurrence(location, role));
            return this;
        }

        /**
         * Records that an asset depends on another; a dependency already recorded, or on the asset
         * itself, is ignored.
         *
         * @param asset an asset of this builder
         * @param dependency another asset of this builder
         * @return this builder
         */
        public Builder dependency(CryptoAsset asset, CryptoAsset dependency) {
            own(asset).addDependency(own(dependency));
            return this;
        }

        /**
         * Records what analyzing an artifact amounted to.
         *
         * @param analysis the artifact's analysis
         * @return this builder
         */
        public Builder artifact(ArtifactAnalysis analysis) {
            check();
            artifacts.add(analysis);
            return this;
        }

        /**
         * Sets how the occurrences are reached, applied to every occurrence when the inventory is
         * built. Without it, every occurrence's reachability is unknown.
         *
         * @param reach whether the code at a location is reached, from which entry points, and by
         *     which path
         * @return this builder
         */
        public Builder reachability(Function<CodeLocation, AssetOccurrence.Reach> reach) {
            check();
            this.reachability = reach;
            return this;
        }

        /**
         * Sets which occurrences' code can't run, applied to every occurrence when the inventory is
         * built. Without it, every occurrence may run.
         *
         * @param missing the missing classes the code at a location can't run without, binary
         *     names, sorted; empty or {@code null} if it may run
         * @return this builder
         */
        public Builder availability(Function<CodeLocation, List<String>> missing) {
            check();
            this.availability = missing;
            return this;
        }

        /**
         * Sets where values are chosen that may be other than those found, applied to every
         * occurrence when the inventory is built. Without it, no occurrence's values are open.
         *
         * @param open whether a value chosen at a location may be other than those found
         * @return this builder
         */
        public Builder openValues(Predicate<CodeLocation> open) {
            check();
            this.openValues = open;
            return this;
        }

        /**
         * Sets why values chosen at locations are unknown, see {@link AssetOccurrence#unresolved()},
         * applied to every occurrence when the inventory is built.
         *
         * @param causes the causes at a location, {@code null} or empty if none
         * @return this builder
         */
        public Builder unresolved(Function<CodeLocation, List<String>> causes) {
            check();
            this.unresolved = causes;
            return this;
        }

        /**
         * Records an entry point of the application.
         *
         * @param entryPoint the entry point
         * @return this builder
         */
        public Builder entryPoint(EntryPoint entryPoint) {
            check();
            entryPoints.add(entryPoint);
            return this;
        }

        /**
         * Adds another inventory: its artifacts and entry points, and its assets merged into those of equal content,
         * with their occurrences and dependencies.
         *
         * @param other the inventory
         * @return this builder
         */
        public Builder add(CryptoInventory other) {
            check();
            artifacts.addAll(other.artifacts());
            entryPoints.addAll(other.entryPoints());
            other.providerJdk().ifPresent(j -> providerJdk = j);
            return addAssets(other.assets());
        }

        /**
         * Adds assets made by another builder, merged into those of equal content, with their
         * occurrences and dependencies.
         *
         * @param assets the assets; those they depend on or that their cipher suites name should
         *     be among them, or added before
         * @return this builder
         */
        public Builder addAssets(List<CryptoAsset> assets) {
            return addAssets(assets, l -> true);
        }

        /**
         * Adds assets, keeping the occurrences a test accepts: an asset none of whose occurrences
         * is kept isn't added, nor are dependencies on it. Except an asset a kept one's properties
         * name, the algorithm of material or of a protocol's cipher suite: it's added, as the
         * properties need it, without the occurrences the test drops, so possibly with none. A view
         * of what's kept, e.g. what's reached, may hold such an asset, there only as the target of
         * a link.
         *
         * @param assets the assets, linked to each other
         * @param keep whether to keep an occurrence, by its location
         * @return this builder
         */
        public Builder addAssets(List<CryptoAsset> assets, Predicate<CodeLocation> keep) {
            check();
            final List<CryptoAsset> kept = assets.stream()
                    .filter(a -> a.occurrences().stream().anyMatch(o -> keep.test(o.location())))
                    .toList();
            final Set<CryptoAsset> keptSet = Collections.newSetFromMap(new IdentityHashMap<>());
            keptSet.addAll(kept);
            final Map<CryptoAsset, CryptoAsset> mapped = new LinkedHashMap<>();
            for (CryptoAsset a : kept) {
                final CryptoAsset mine = map(a, mapped);
                a.occurrences().stream().filter(o -> keep.test(o.location())).forEach(mine::addOccurrence);
            }
            for (CryptoAsset a : kept) {
                for (CryptoAsset d : a.dependsOn()) {
                    if (keptSet.contains(d)) {
                        map(a, mapped).addDependency(map(d, mapped));
                    }
                }
            }
            return this;
        }

        /** The asset of this builder for an asset of another inventory. */
        private CryptoAsset map(CryptoAsset a, Map<CryptoAsset, CryptoAsset> mapped) {
            final CryptoAsset done = mapped.get(a);
            if (done != null) {
                return done;
            }
            CryptoAssetProperties properties = a.properties();
            if (properties instanceof CryptoAssetProperties.Protocol p && !p.cipherSuites().isEmpty()) {
                final List<CipherSuite> suites = new ArrayList<>();
                for (CipherSuite s : p.cipherSuites()) {
                    suites.add(new CipherSuite(s.name(),
                            s.algorithms().stream().map(x -> map(x, mapped)).toList(), s.identifiers()));
                }
                properties = new CryptoAssetProperties.Protocol(p.type(), p.version(), suites, p.oid());
            } else if (properties instanceof CryptoAssetProperties.RelatedMaterial m && m.algorithm() != null) {
                properties = new CryptoAssetProperties.RelatedMaterial(m.type(), m.size(), map(m.algorithm(), mapped), m.oid());
            }
            final CryptoAsset mine = asset(a.name(), properties);
            mapped.put(a, mine);
            return mine;
        }

        /**
         * Records the JDK whose providers provider resolution consulted.
         *
         * @param jdk its vendor and version
         * @return this builder
         */
        public Builder providerJdk(String jdk) {
            check();
            this.providerJdk = jdk;
            return this;
        }

        /**
         * Builds the inventory. The builder can't be used afterwards.
         *
         * @return the inventory, with the assets in the order they were first created
         */
        public CryptoInventory build() {
            check();
            built = true;
            if (openValues != null) {
                assets.values().forEach(a -> a.replaceOccurrences(o -> openValues.test(o.location()) ? o.withOpenValues() : o));
            }
            if (unresolved != null) {
                assets.values().forEach(a -> a.replaceOccurrences(o -> {
                    final List<String> causes = unresolved.apply(o.location());
                    return causes == null || causes.isEmpty() ? o : o.withUnresolved(causes);
                }));
            }
            if (availability != null) {
                assets.values().forEach(a -> a.replaceOccurrences(o -> {
                    final List<String> missing = availability.apply(o.location());
                    return missing == null || missing.isEmpty() ? o : o.withUnavailable(missing);
                }));
            }
            if (reachability != null) {
                assets.values().forEach(a -> a.replaceOccurrences(o -> o.withReach(reachability.apply(o.location()))));
            }
            return new CryptoInventory(artifacts, new ArrayList<>(assets.values()), entryPoints, providerJdk);
        }

        private CryptoAsset own(CryptoAsset asset) {
            check();
            final CryptoAsset mine = assets.get(asset);
            if (mine != asset) {
                throw new IllegalArgumentException("Not an asset of this builder: " + asset);
            }
            return mine;
        }

        private void check() {
            if (built) {
                throw new IllegalStateException("The inventory was built already");
            }
        }
    }
}
