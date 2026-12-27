package io.github.aloubyansky.cryptid;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;

import io.github.aloubyansky.cryptid.CryptoAssetProperties.Algorithm;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.CryptoFunction;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.MaterialType;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.Primitive;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.RelatedMaterial;

class CryptoInventoryTest {

    private static final ArtifactCoordinates LIB = ArtifactCoordinates.jar("org.acme", "lib", "1.0");
    private static final Algorithm SHA256 = new Algorithm(Primitive.HASH, "256", null, null, null,
            Set.of(CryptoFunction.DIGEST), null);
    private static final RelatedMaterial KEY = new RelatedMaterial(MaterialType.SECRET_KEY, null, null);

    private static CodeLocation at(ArtifactCoordinates artifact, int line) {
        return new CodeLocation(artifact, "org/acme/Foo.java", new MethodId("org.acme.Foo", "run", "()V"), line,
                new MethodId("java.security.MessageDigest", "getInstance",
                        "(Ljava/lang/String;)Ljava/security/MessageDigest;"));
    }

    @Test
    void mergesAssetsOfEqualContent() {
        final CryptoInventory.Builder b = CryptoInventory.builder();
        final CryptoAsset first = b.asset("SHA-256", SHA256);
        final CryptoAsset second = b.asset("SHA-256",
                new Algorithm(Primitive.HASH, "256", null, null, null, Set.of(CryptoFunction.DIGEST), null));
        assertSame(first, second);
        b.occurrence(first, at(LIB, 1)).occurrence(second, at(LIB, 1)).occurrence(second, at(LIB, 2));
        final CryptoInventory inventory = b.build();
        assertEquals(1, inventory.assets().size());
        assertEquals(List.of(at(LIB, 1), at(LIB, 2)),
                inventory.assets().get(0).occurrences().stream().map(AssetOccurrence::location).toList());
    }

    @Test
    void keepsAssetsOfDifferentContentApart() {
        final CryptoInventory.Builder b = CryptoInventory.builder();
        assertEquals(b.asset("SHA-256", SHA256), b.asset("SHA-256", SHA256));
        b.asset("SHA-256", new Algorithm(Primitive.HASH, "256", null, null, null, Set.of(), null));
        b.asset("SHA-384", SHA256);
        assertEquals(3, b.build().assets().size());
    }

    @Test
    void linksDependenciesIncludingCycles() {
        final CryptoInventory.Builder b = CryptoInventory.builder();
        final CryptoAsset key = b.asset("secret-key", KEY);
        final CryptoAsset hmac = b.asset("HMAC-SHA256", new Algorithm(Primitive.MAC, null, null, null, null, Set.of(), null));
        b.dependency(key, hmac).dependency(hmac, key).dependency(key, hmac).dependency(key, key);
        b.build();
        assertEquals(List.of(hmac), key.dependsOn());
        assertEquals(List.of(key), hmac.dependsOn());
    }

    @Test
    void rejectsForeignAssetsAndReuse() {
        final CryptoInventory.Builder other = CryptoInventory.builder();
        final CryptoAsset foreign = other.asset("SHA-256", SHA256);
        final CryptoInventory.Builder b = CryptoInventory.builder();
        b.asset("SHA-256", SHA256);
        assertThrows(IllegalArgumentException.class, () -> b.occurrence(foreign, at(LIB, 1)));
        b.build();
        assertThrows(IllegalStateException.class, () -> b.asset("MD5", SHA256));
        assertThrows(IllegalStateException.class, b::build);
    }

    @Test
    void occurrencesAreIdentifiedByLocation() {
        final CryptoInventory.Builder b = CryptoInventory.builder();
        final CryptoAsset sha = b.asset("SHA-256", SHA256);
        b.occurrence(sha, at(LIB, 1)).occurrence(sha, at(LIB, 1));
        final AssetOccurrence o = b.build().assets().get(0).occurrences().get(0);
        assertEquals(1, sha.occurrences().size());
        assertEquals(at(LIB, 1), o.location());
        assertEquals(AssetOccurrence.Reachability.UNKNOWN, o.reachability());
    }
}
