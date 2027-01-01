package io.github.aloubyansky.cryptid.analysis;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.aloubyansky.cryptid.AssetOccurrence;
import io.github.aloubyansky.cryptid.CipherSuite;
import io.github.aloubyansky.cryptid.CodeLocation;
import io.github.aloubyansky.cryptid.CryptoAsset;
import io.github.aloubyansky.cryptid.CryptoAssetProperties;
import io.github.aloubyansky.cryptid.CryptoInventory;
import io.github.aloubyansky.cryptid.Limits;
import io.github.aloubyansky.cryptid.jca.Served;
import io.github.aloubyansky.cryptid.reach.ProgramReach;
import io.github.aloubyansky.cryptid.scan.ArtifactScan;

/**
 * Merges the scans of a run's artifacts into its inventory: assets of equal content into one, with
 * their occurrences and dependencies, each occurrence with how its code is reached and what it
 * can't run without.
 */
public final class InventoryMerge {

    /** What is known of the code at a location. */
    private record Code(AssetOccurrence.Reach reach, List<String> missing) {
    }

    private final CryptoInventory.Builder inventory = CryptoInventory.builder();
    private final ProgramReach reach;
    private final Served served;
    /** By location, as several assets, and scans, may have an occurrence at one. */
    private final Map<CodeLocation, Code> code = new HashMap<>();

    private InventoryMerge(ProgramReach reach, Served served) {
        this.reach = reach;
        this.served = served;
    }

    /**
     * Merges scans, in their order, so that the inventory is the same in every run.
     *
     * @param scans the scans, in the order of the artifacts
     * @param reach what of the program can run
     * @param served the providers' classes serving the reached uses: an occurrence only a JDK
     *        callback on a provider's class reads is left out if the class is known to serve none
     * @param limits the limits the analysis kept to
     * @return the inventory, with the analysis of every scan, the entry points and the JDK consulted
     */
    public static CryptoInventory merge(List<ArtifactScan> scans, ProgramReach reach, Served served, Limits limits) {
        final InventoryMerge merge = new InventoryMerge(reach, served);
        reach.entryPoints().forEach(merge.inventory::entryPoint);
        merge.inventory.limits(limits);
        served.jdk().ifPresent(merge.inventory::providerJdk);
        for (ArtifactScan s : scans) {
            merge.inventory.artifact(s.analysis());
            merge.add(s);
        }
        return merge.inventory.build();
    }

    /**
     * Adds a scan's assets. One none of whose occurrences is kept isn't added, nor are
     * dependencies on it. Except an asset a kept one's properties name, the algorithm of material
     * or of a protocol's cipher suite: it's added, as the properties need it, without the
     * occurrences left out, so possibly with none.
     */
    private void add(ArtifactScan scan) {
        final List<CryptoAsset> kept = new ArrayList<>(scan.assets().size());
        for (CryptoAsset a : scan.assets()) {
            for (AssetOccurrence o : a.occurrences()) {
                if (keeps(scan, a, o)) {
                    kept.add(a);
                    break;
                }
            }
        }
        final Set<CryptoAsset> keptSet = Collections.newSetFromMap(new IdentityHashMap<>());
        keptSet.addAll(kept);
        final Map<CryptoAsset, CryptoAsset> merged = new HashMap<>();
        for (CryptoAsset a : kept) {
            final CryptoAsset mine = merged(a, merged);
            for (AssetOccurrence o : a.occurrences()) {
                if (keeps(scan, a, o)) {
                    final Code c = code.computeIfAbsent(o.location(), this::code);
                    inventory.occurrence(mine, o.location(), o.role(), o.marks(),
                            c.reach(), c.missing());
                }
            }
        }
        for (CryptoAsset a : kept) {
            for (CryptoAsset d : a.dependsOn()) {
                if (keptSet.contains(d)) {
                    inventory.dependency(merged(a, merged), merged(d, merged));
                }
            }
        }
    }

    private boolean keeps(ArtifactScan scan, CryptoAsset a, AssetOccurrence o) {
        final Set<String> classes = scan.served().getOrDefault(a, Map.of()).get(o.location());
        if (classes == null) {
            return true;
        }
        for (String c : classes) {
            if (served.mayServe(c)) {
                return true;
            }
        }
        return false;
    }

    private Code code(CodeLocation location) {
        final List<String> missing = reach.missingFor(location);
        return new Code(reach.at(location), missing == null ? List.of() : missing);
    }

    /** The inventory's asset for a scan's, whose properties name assets of the inventory too. */
    private CryptoAsset merged(CryptoAsset a, Map<CryptoAsset, CryptoAsset> merged) {
        final CryptoAsset done = merged.get(a);
        if (done != null) {
            return done;
        }
        CryptoAssetProperties properties = a.properties();
        if (properties instanceof CryptoAssetProperties.Protocol p && !p.cipherSuites().isEmpty()) {
            final List<CipherSuite> suites = new ArrayList<>(p.cipherSuites().size());
            for (CipherSuite s : p.cipherSuites()) {
                suites.add(new CipherSuite(s.name(), s.algorithms().stream().map(x -> merged(x, merged)).toList(),
                        s.identifiers()));
            }
            properties = new CryptoAssetProperties.Protocol(p.type(), p.version(), suites, p.oid());
        } else if (properties instanceof CryptoAssetProperties.RelatedMaterial m && m.algorithm() != null) {
            properties = new CryptoAssetProperties.RelatedMaterial(m.type(), m.size(), m.format(),
                    merged(m.algorithm(), merged), m.oid());
        }
        final CryptoAsset mine = inventory.asset(a.name(), properties);
        merged.put(a, mine);
        return mine;
    }
}
