package io.github.aloubyansky.cryptid.scan;

import io.github.aloubyansky.cryptid.ArtifactAnalysis;
import io.github.aloubyansky.cryptid.CryptoAsset;
import java.util.List;

/**
 * The result of scanning one JAR: what scanning it amounted to, and the assets found in it. The
 * assets' occurrences may be in other artifacts, where callers pass values in, so this isn't an
 * inventory of the artifact; the inventory of an analysis merges these.
 *
 * @param analysis what scanning the JAR amounted to
 * @param assets the assets found, linked to each other
 * @param unknownOriginReads the field reads on objects of unknown origin, which gave nothing; 0
 *     if not scanned in this run
 */
public record ArtifactScan(ArtifactAnalysis analysis, List<CryptoAsset> assets, int unknownOriginReads) {

    /** Copies the assets. */
    public ArtifactScan {
        assets = List.copyOf(assets);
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
