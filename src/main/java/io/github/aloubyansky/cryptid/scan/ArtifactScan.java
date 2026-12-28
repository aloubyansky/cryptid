package io.github.aloubyansky.cryptid.scan;

import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.aloubyansky.cryptid.ArtifactAnalysis;
import io.github.aloubyansky.cryptid.CodeLocation;
import io.github.aloubyansky.cryptid.CryptoAsset;
import io.github.aloubyansky.cryptid.jca.JcaUse;
import io.github.aloubyansky.cryptid.jca.ProviderInstall;

/**
 * The result of scanning one JAR: what scanning it amounted to, and the assets found in it. The
 * assets' occurrences may be in other artifacts, where callers pass values in, so this isn't an
 * inventory of the artifact; the inventory of an analysis merges these.
 *
 * @param analysis what scanning the JAR amounted to
 * @param assets the assets found, linked to each other
 * @param unknownOriginReads the field reads on objects of unknown origin, which gave nothing; 0
 *        if not scanned in this run
 * @param uses the JCA uses detected, which provider resolution resolves
 * @param served occurrences reported only if a reached use resolves to one of the classes given,
 *        providers' SPI classes the JCA creates from registrations: asset -> location -> binary class
 *        names. By asset, as keys of many algorithms, each of another class, may be made at one place
 * @param installs the methods installing a security provider
 */
public record ArtifactScan(ArtifactAnalysis analysis, List<CryptoAsset> assets, int unknownOriginReads, List<JcaUse> uses,
        Map<CryptoAsset, Map<CodeLocation, Set<String>>> served, List<ProviderInstall> installs) {

    /** Copies the assets, the uses, the served occurrences and the installs. */
    public ArtifactScan {
        assets = List.copyOf(assets);
        uses = List.copyOf(uses);
        served = Map.copyOf(served);
        installs = List.copyOf(installs);
    }

    /**
     * A scan without uses or occurrences to resolve.
     *
     * @param analysis what scanning the JAR amounted to
     * @param assets the assets found
     * @param unknownOriginReads the field reads on objects of unknown origin
     */
    public ArtifactScan(ArtifactAnalysis analysis, List<CryptoAsset> assets, int unknownOriginReads) {
        this(analysis, assets, unknownOriginReads, List.of(), Map.of(), List.of());
    }

    /**
     * A scan without a count of field reads, e.g. one reused from an earlier run.
     *
     * @param analysis what scanning the JAR amounted to
     * @param assets the assets found
     */
    public ArtifactScan(ArtifactAnalysis analysis, List<CryptoAsset> assets) {
        this(analysis, assets, 0);
    }
}
