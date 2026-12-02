package io.github.aloubyansky.cryptid.scan;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;

import io.github.aloubyansky.cryptid.CryptoAsset;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.Algorithm;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.Primitive;
import io.github.aloubyansky.cryptid.CryptoInventory;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import org.cyclonedx.model.Dependency;
import org.junit.jupiter.api.Test;

/** Which algorithms material is for, of those a finding links it to, and a finding's links. */
class AssetCollectorTest {

    private final CryptoInventory.Builder b = CryptoInventory.builder();

    private CryptoAsset algorithm(String name) {
        return b.asset(name, new Algorithm(Primitive.PKE, null, null, null, null, null, null));
    }

    private static Dependency entry(String ref, String... targets) {
        final Dependency d = new Dependency(ref);
        for (String target : targets) {
            d.addDependency(new Dependency(target));
        }
        return d;
    }

    @Test
    void entriesOfOneRefAreMerged() {
        final Dependency first = entry("key", "RSA");
        final Dependency other = entry("cipher", "AES");
        final Map<String, Dependency> linked = AssetCollector.linked(
                List.of(first, other, entry("key", "SHA-256"), entry("none")));
        assertEquals(List.of("RSA", "SHA-256"), linked.get("key").getDependencies().stream().map(Dependency::getRef).toList());
        // an entry of one ref is kept as it is, and entries without targets are left out
        assertSame(other, linked.get("cipher"));
        assertEquals(List.of("RSA"), first.getDependencies().stream().map(Dependency::getRef).toList());
        assertFalse(linked.containsKey("none"));
    }

    @Test
    void theAlgorithmExtendingTheOthers() {
        // a key pair generator for EC, initialized with a curve: the key is the curve's
        final CryptoAsset ec = algorithm("EC");
        final CryptoAsset curve = algorithm("EC-secp384r1");
        assertEquals(List.of(curve), AssetCollector.materialAlgorithms(List.of(ec, curve)));
    }

    @Test
    void theOnlyAlgorithm() {
        final CryptoAsset rsa = algorithm("RSA-2048");
        assertEquals(List.of(rsa), AssetCollector.materialAlgorithms(List.of(rsa)));
    }

    @Test
    void eachAlgorithmWhenNoneExtendsTheOthers() {
        // neither name extends the other: one material each, rather than a guess
        final CryptoAsset ec = algorithm("EC");
        final CryptoAsset ecdh = algorithm("ECDH");
        final CryptoAsset rsa = algorithm("RSA");
        assertEquals(List.of(ec, ecdh, rsa), AssetCollector.materialAlgorithms(List.of(ec, ecdh, rsa)));
    }

    @Test
    void noAlgorithm() {
        assertEquals(Collections.singletonList(null), AssetCollector.materialAlgorithms(List.of()));
    }
}
