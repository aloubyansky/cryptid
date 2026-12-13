package io.github.aloubyansky.cryptid.scan;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Collections;
import java.util.List;

import org.junit.jupiter.api.Test;

import io.github.aloubyansky.cryptid.CryptoAsset;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.Algorithm;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.Primitive;
import io.github.aloubyansky.cryptid.CryptoInventory;

/** Which algorithms material is for, of those a finding links it to, and a finding's links. */
class AssetCollectorTest {

    private final CryptoInventory.Builder b = CryptoInventory.builder();

    private CryptoAsset algorithm(String name) {
        return b.asset(name, new Algorithm(Primitive.PKE, null, null, null, null, null, null));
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
