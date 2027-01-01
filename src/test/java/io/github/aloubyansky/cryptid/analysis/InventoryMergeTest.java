package io.github.aloubyansky.cryptid.analysis;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

import io.github.aloubyansky.cryptid.ArtifactAnalysis;
import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.AssetOccurrence;
import io.github.aloubyansky.cryptid.CipherSuite;
import io.github.aloubyansky.cryptid.CodeLocation;
import io.github.aloubyansky.cryptid.CryptoAsset;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.Algorithm;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.CryptoFunction;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.MaterialType;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.Primitive;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.Protocol;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.ProtocolType;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.RelatedMaterial;
import io.github.aloubyansky.cryptid.CryptoInventory;
import io.github.aloubyansky.cryptid.Limits;
import io.github.aloubyansky.cryptid.MethodId;
import io.github.aloubyansky.cryptid.OccurrenceMarks;
import io.github.aloubyansky.cryptid.jca.Served;
import io.github.aloubyansky.cryptid.scan.ArtifactScan;

class InventoryMergeTest {

    private static final ArtifactCoordinates LIB = ArtifactCoordinates.jar("org.acme", "lib", "1.0");
    private static final ArtifactCoordinates APP = ArtifactCoordinates.jar("org.acme", "app", "1.0");
    private static final Algorithm SHA256 = new Algorithm(Primitive.HASH, "256", null, null, null,
            Set.of(CryptoFunction.DIGEST), null);
    private static final RelatedMaterial KEY = new RelatedMaterial(MaterialType.SECRET_KEY, null, null);

    private static CodeLocation at(ArtifactCoordinates artifact, int line) {
        return new CodeLocation(artifact, "org/acme/Foo.java", new MethodId("org.acme.Foo", "run", "()V"), line, null);
    }

    private static ArtifactAnalysis analysis(ArtifactCoordinates artifact) {
        return new ArtifactAnalysis(artifact, ArtifactAnalysis.Outcome.ANALYZED, 3, 2, 0, null);
    }

    private static List<CodeLocation> locations(CryptoAsset asset) {
        return asset.occurrences().stream().map(AssetOccurrence::location).toList();
    }

    private static List<String> names(CryptoInventory inventory) {
        return inventory.assets().stream().map(CryptoAsset::name).toList();
    }

    @Test
    void mergesScansByContent() {
        final CryptoInventory.Builder lib = CryptoInventory.builder();
        final CryptoAsset libKey = lib.asset("secret-key", KEY);
        final CryptoAsset libSha = lib.asset("SHA-256", SHA256);
        lib.occurrence(libKey, at(LIB, 1)).occurrence(libSha, at(LIB, 2)).dependency(libKey, libSha);
        final CryptoInventory.Builder app = CryptoInventory.builder();
        final CryptoAsset appSha = app.asset("SHA-256", SHA256);
        final CryptoAsset tls = app.asset("TLS", new Protocol(ProtocolType.TLS, "1.3",
                List.of(new CipherSuite("TLS_AES_128_GCM_SHA256", List.of(appSha), List.of("0x13", "0x01"))), null));
        app.occurrence(appSha, at(APP, 5)).occurrence(tls, at(APP, 6));

        final CryptoInventory merged = Inventories.of(new ArtifactScan(analysis(LIB), lib.build().assets()),
                new ArtifactScan(analysis(APP), app.build().assets()));
        assertEquals(List.of("secret-key", "SHA-256", "TLS"), names(merged));
        final CryptoAsset sha = merged.assets().get(1);
        assertEquals(List.of(at(LIB, 2), at(APP, 5)), locations(sha));
        assertSame(sha, merged.assets().get(0).dependsOn().get(0));
        // the cipher suite refers to the merged inventory's asset
        assertSame(sha, ((Protocol) merged.assets().get(2).properties()).cipherSuites().get(0).algorithms().get(0));
        assertEquals(List.of(LIB, APP), merged.artifacts().stream().map(ArtifactAnalysis::artifact).toList());
    }

    @Test
    void mergesMarksOfOneLocation() {
        final CryptoInventory.Builder lib = CryptoInventory.builder();
        lib.occurrence(lib.asset("SHA-256", SHA256), at(APP, 1), AssetOccurrence.Role.PROVISION,
                new OccurrenceMarks(false, List.of("b")));
        final CryptoInventory.Builder app = CryptoInventory.builder();
        app.occurrence(app.asset("SHA-256", SHA256), at(APP, 1), AssetOccurrence.Role.PROVISION,
                new OccurrenceMarks(true, List.of("a")));

        final List<AssetOccurrence> occurrences = Inventories.of(new ArtifactScan(analysis(LIB), lib.build().assets()),
                new ArtifactScan(analysis(APP), app.build().assets())).assets().get(0).occurrences();
        assertEquals(1, occurrences.size());
        assertEquals(AssetOccurrence.Role.PROVISION, occurrences.get(0).role());
        assertTrue(occurrences.get(0).openValues());
        assertEquals(List.of("a", "b"), occurrences.get(0).unresolved());
    }

    @Test
    void leavesOutOccurrencesOfClassesServingNothing() {
        final CryptoInventory.Builder b = CryptoInventory.builder();
        final CryptoAsset sha = b.asset("SHA-256", SHA256);
        final CryptoAsset md5 = b.asset("MD5", new Algorithm(Primitive.HASH, "128", null, null, null, Set.of(), null));
        final CryptoAsset hmac = b.asset("HMAC", new Algorithm(Primitive.MAC, null, null, null, null, Set.of(), null));
        final CryptoAsset key = b.asset("secret-key", new RelatedMaterial(MaterialType.SECRET_KEY, null, hmac, null));
        b.occurrence(sha, at(LIB, 1)).occurrence(sha, at(LIB, 2)).occurrence(md5, at(LIB, 2)).occurrence(hmac, at(LIB, 2))
                .occurrence(key, at(LIB, 3)).dependency(sha, md5).dependency(key, sha);
        final Map<CodeLocation, Set<String>> unused = Map.of(at(LIB, 2), Set.of("org.acme.Unused"));
        final ArtifactScan scan = new ArtifactScan(analysis(LIB), b.build().assets(), 0, List.of(),
                Map.of(sha, unused, md5, unused, hmac, unused, key, Map.of(at(LIB, 3), Set.of("org.acme.Used"))), List.of());

        final CryptoInventory merged = InventoryMerge.merge(List.of(scan), Inventories.unknownReach(),
                new Served(Optional.of(Set.of("org.acme.Used")), Optional.of("Acme 21")), Limits.defaults());
        assertEquals(Optional.of("Acme 21"), merged.providerJdk());
        // HMAC is there only as the key names it
        assertEquals(List.of("SHA-256", "HMAC", "secret-key"), names(merged));
        final CryptoAsset mergedSha = merged.assets().get(0);
        assertEquals(List.of(at(LIB, 1)), locations(mergedSha));
        assertEquals(List.of(), mergedSha.dependsOn());
        assertEquals(List.of(), locations(merged.assets().get(1)));
        assertEquals(List.of(mergedSha), merged.assets().get(2).dependsOn());

        // any class may serve if it isn't known which do
        assertEquals(List.of("SHA-256", "MD5", "HMAC", "secret-key"), names(Inventories.of(scan)));
    }

    /** Keys of several algorithms made at one place, each for another class: those of the used class only. */
    @Test
    void leavesOutByAssetAtOnePlace() {
        final CryptoInventory.Builder b = CryptoInventory.builder();
        final CryptoAsset aes = b.asset("AES", new Algorithm(Primitive.BLOCK_CIPHER, null, null, null, null, Set.of(), null));
        final CryptoAsset des = b.asset("DES", new Algorithm(Primitive.BLOCK_CIPHER, null, null, null, null, Set.of(), null));
        final CryptoAsset aesKey = b.asset("secret-key", new RelatedMaterial(MaterialType.SECRET_KEY, null, aes, null));
        final CryptoAsset desKey = b.asset("secret-key", new RelatedMaterial(MaterialType.SECRET_KEY, null, des, null));
        b.occurrence(aes, at(LIB, 1)).occurrence(des, at(LIB, 2)).occurrence(aesKey, at(LIB, 3)).occurrence(desKey, at(LIB, 3));
        final ArtifactScan scan = new ArtifactScan(analysis(LIB), b.build().assets(), 0, List.of(),
                Map.of(des, Map.of(at(LIB, 2), Set.of("org.acme.Des")), desKey, Map.of(at(LIB, 3), Set.of("org.acme.Des")),
                        aesKey, Map.of(at(LIB, 3), Set.of("org.acme.Aes", "org.acme.Des"))),
                List.of());
        final CryptoInventory merged = InventoryMerge.merge(List.of(scan), Inventories.unknownReach(),
                new Served(Optional.of(Set.of("org.acme.Aes")), Optional.empty()), Limits.defaults());
        assertEquals(List.of("AES", "secret-key"), names(merged));
        assertEquals(List.of(at(LIB, 3)), locations(merged.assets().get(1)));
    }
}
