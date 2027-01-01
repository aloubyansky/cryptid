package io.github.aloubyansky.cryptid;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * The crypto assets found in a set of artifacts, which a CBOM is written from, with the entry
 * points of the application they belong to.
 */
public final class CryptoInventory {

    private final List<ArtifactAnalysis> artifacts;
    private final List<CryptoAsset> assets;
    private final List<EntryPoint> entryPoints;
    private final String providerJdk;
    private final Limits limits;

    private CryptoInventory(List<ArtifactAnalysis> artifacts, List<CryptoAsset> assets, List<EntryPoint> entryPoints,
            String providerJdk, Limits limits) {
        this.artifacts = List.copyOf(artifacts);
        this.assets = List.copyOf(assets);
        this.entryPoints = List.copyOf(entryPoints);
        this.providerJdk = providerJdk;
        this.limits = limits;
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
     *         JDK's providers weren't consulted, e.g. when the reached code inserts a provider first
     */
    public Optional<String> providerJdk() {
        return Optional.ofNullable(providerJdk);
    }

    /**
     * The limits the analysis kept to, which an occurrence they made less precise names, see {@link
     * AssetOccurrence#limits()}.
     *
     * @return the limits; empty if not known
     */
    public Optional<Limits> limits() {
        return Optional.ofNullable(limits);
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
        private String providerJdk;
        private Limits limits;
        private final Map<CryptoAsset, CryptoAsset> assets = new LinkedHashMap<>();
        private boolean built;

        private Builder() {
        }

        /**
         * Returns the asset of a content, creating it on first use.
         *
         * @param name the asset's name
         * @param properties its properties; a protocol's cipher suites, and material's algorithm,
         *        must be assets of this builder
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
            return occurrence(asset, location, role, OccurrenceMarks.NONE);
        }

        /**
         * Records an occurrence of an asset with its role and what its values say beyond their
         * constants; for one already recorded at the location, only the marks are added.
         *
         * @param asset an asset of this builder
         * @param location where it occurs
         * @param role what the code there does with it
         * @param marks whether its values there are open, and why they're unknown
         * @return this builder
         */
        public Builder occurrence(CryptoAsset asset, CodeLocation location, AssetOccurrence.Role role, OccurrenceMarks marks) {
            return occurrence(asset, location, role, marks, AssetOccurrence.Reach.UNKNOWN, List.of());
        }

        /**
         * Records an occurrence of an asset with all that is known about it; for one already
         * recorded at the location, only the marks are added.
         *
         * @param asset an asset of this builder
         * @param location where it occurs
         * @param role what the code there does with it
         * @param marks whether its values there are open, and why they're unknown
         * @param reach whether the code there is reached, from which entry points, and by which path
         * @param unavailable the missing classes the code there can't run without, binary names,
         *        sorted; empty if it may run
         * @return this builder
         */
        public Builder occurrence(CryptoAsset asset, CodeLocation location, AssetOccurrence.Role role, OccurrenceMarks marks,
                AssetOccurrence.Reach reach, List<String> unavailable) {
            own(asset).addOccurrence(
                    new AssetOccurrence(location, role, reach, unavailable, marks));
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
         * Records the limits the analysis kept to.
         *
         * @param limits the limits
         * @return this builder
         */
        public Builder limits(Limits limits) {
            check();
            this.limits = limits;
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
            return new CryptoInventory(artifacts, new ArrayList<>(assets.values()), entryPoints, providerJdk, limits);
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
