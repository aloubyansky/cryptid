package io.github.aloubyansky.cryptid.cyclonedx;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.aloubyansky.cryptid.CryptoAsset;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.Algorithm;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.MaterialType;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.Primitive;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.RelatedMaterial;
import io.github.aloubyansky.cryptid.CryptoInventory;
import java.util.List;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.component.crypto.AlgorithmProperties;
import org.cyclonedx.model.component.crypto.RelatedCryptographicAsset;
import org.junit.jupiter.api.Test;

/** The 1.7 parts of the crypto properties written: families, curves and related assets. */
class CryptoAssetComponentsTest {

    private static Algorithm algorithm(Primitive primitive, String curve) {
        return new Algorithm(primitive, null, curve, null, null, null, null);
    }

    private static Component component(Bom bom, String name) {
        return bom.getComponents().stream().filter(c -> c.getName().startsWith(name)).findFirst().orElseThrow();
    }

    @Test
    void keyMaterialLinksTheAlgorithmsItsFor() {
        final CryptoInventory.Builder b = CryptoInventory.builder();
        final CryptoAsset aes = b.asset("AES-128-GCM", algorithm(Primitive.AE, null));
        final CryptoAsset hmac = b.asset("HMAC-SHA-256", algorithm(Primitive.MAC, null));
        final CryptoAsset key = b.asset("secret-key", new RelatedMaterial(MaterialType.SECRET_KEY, 128, null));
        final CryptoAsset salt = b.asset("salt", new RelatedMaterial(MaterialType.SALT, null, null));
        b.dependency(key, aes).dependency(key, hmac);
        final Bom bom = CbomWriter.toBom(b.build(), c -> List.of(), null);

        final List<RelatedCryptographicAsset> related = component(bom, "secret-key").getCryptoProperties()
                .getRelatedCryptoMaterialProperties().getRelatedCryptographicAssets();
        assertEquals(List.of("algorithm", "algorithm"), related.stream().map(RelatedCryptographicAsset::getType).toList());
        assertEquals(List.of(component(bom, "AES-128-GCM").getBomRef(), component(bom, "HMAC-SHA-256").getBomRef()),
                related.stream().map(RelatedCryptographicAsset::getRef).toList());
        // nor as dependencies, as CycloneDX's CBOM guide models keys
        final String keyRef = component(bom, "secret-key").getBomRef();
        assertTrue(bom.getDependencies() == null || bom.getDependencies().stream().noneMatch(d -> d.getRef().equals(keyRef)));
        // the deprecated single link isn't written, and material without links has none
        assertNull(component(bom, "secret-key").getCryptoProperties().getRelatedCryptoMaterialProperties().getAlgorithmRef());
        assertNull(component(bom, "salt").getCryptoProperties().getRelatedCryptoMaterialProperties().getRelatedCryptographicAssets());
    }

    @Test
    void relatedMaterialIsTypedInCamelCase() {
        final CryptoInventory.Builder b = CryptoInventory.builder();
        final CryptoAsset publicKey = b.asset("public-key", new RelatedMaterial(MaterialType.PUBLIC_KEY, null, null));
        final CryptoAsset privateKey = b.asset("private-key", new RelatedMaterial(MaterialType.PRIVATE_KEY, null, null));
        b.dependency(privateKey, publicKey);
        final Bom bom = CbomWriter.toBom(b.build(), c -> List.of(), null);
        assertEquals("publicKey", component(bom, "private-key").getCryptoProperties().getRelatedCryptoMaterialProperties()
                .getRelatedCryptographicAssets().get(0).getType());
    }

    @Test
    void theJdkWhoseProvidersServedInTheMetadata() {
        final Bom with = CbomWriter.toBom(CryptoInventory.builder().providerJdk("Eclipse Adoptium 21.0.5+11-LTS").build(),
                c -> List.of(), null);
        assertEquals(List.of("Eclipse Adoptium 21.0.5+11-LTS"), with.getMetadata().getProperties().stream()
                .filter(p -> p.getName().equals("cryptid:providers:jdk")).map(p -> p.getValue()).toList());
        final Bom without = CbomWriter.toBom(CryptoInventory.builder().build(), c -> List.of(), null);
        assertTrue(without.getMetadata().getProperties() == null
                || without.getMetadata().getProperties().stream().noneMatch(p -> p.getName().equals("cryptid:providers:jdk")));
    }

    @Test
    void algorithmsKeepTheirDependencies() {
        final CryptoInventory.Builder b = CryptoInventory.builder();
        final CryptoAsset hmac = b.asset("HMAC-SHA-256", algorithm(Primitive.MAC, null));
        final CryptoAsset sha = b.asset("SHA-256", algorithm(Primitive.HASH, null));
        b.dependency(hmac, sha);
        final Bom bom = CbomWriter.toBom(b.build(), c -> List.of(), null);
        final String hmacRef = component(bom, "HMAC-SHA-256").getBomRef();
        assertEquals(List.of(component(bom, "SHA-256").getBomRef()), bom.getDependencies().stream()
                .filter(d -> d.getRef().equals(hmacRef)).findFirst().orElseThrow()
                .getDependencies().stream().map(d -> d.getRef()).toList());
    }

    @Test
    void familiesAndCurvesFromTheRegistry() {
        final CryptoInventory.Builder b = CryptoInventory.builder();
        b.asset("ECDSA", algorithm(Primitive.SIGNATURE, "secp256r1"));
        b.asset("EdDSA", algorithm(Primitive.SIGNATURE, "Edwards25519"));
        b.asset("Kalyna-128", algorithm(Primitive.BLOCK_CIPHER, null));
        final Bom bom = CbomWriter.toBom(b.build(), c -> List.of(), null);

        final AlgorithmProperties ecdsa = component(bom, "ECDSA").getCryptoProperties().getAlgorithmProperties();
        assertEquals("ECDSA", ecdsa.getAlgorithmFamily());
        assertEquals("secg/secp256r1", ecdsa.getEllipticCurve());
        assertNull(ecdsa.getCurve());
        // a curve the registry hasn't stays in the deprecated field
        final AlgorithmProperties eddsa = component(bom, "EdDSA").getCryptoProperties().getAlgorithmProperties();
        assertEquals("EdDSA", eddsa.getAlgorithmFamily());
        assertNull(eddsa.getEllipticCurve());
        assertEquals("Edwards25519", eddsa.getCurve());
        assertNull(component(bom, "Kalyna-128").getCryptoProperties().getAlgorithmProperties().getAlgorithmFamily());
    }
}
