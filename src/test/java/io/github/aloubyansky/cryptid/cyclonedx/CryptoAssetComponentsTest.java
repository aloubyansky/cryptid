package io.github.aloubyansky.cryptid.cyclonedx;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Property;
import org.cyclonedx.model.component.crypto.AlgorithmProperties;
import org.cyclonedx.model.component.crypto.RelatedCryptographicAsset;
import org.junit.jupiter.api.Test;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.AssetOccurrence;
import io.github.aloubyansky.cryptid.CodeLocation;
import io.github.aloubyansky.cryptid.CryptoAsset;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.Algorithm;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.MaterialType;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.Primitive;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.RelatedMaterial;
import io.github.aloubyansky.cryptid.CryptoInventory;
import io.github.aloubyansky.cryptid.Limit;
import io.github.aloubyansky.cryptid.Limits;
import io.github.aloubyansky.cryptid.MethodId;
import io.github.aloubyansky.cryptid.OccurrenceMarks;

/** The 1.7 parts of the crypto properties written: families, curves and related assets. */
class CryptoAssetComponentsTest {

    private static Algorithm algorithm(Primitive primitive, String curve) {
        return new Algorithm(primitive, null, curve, null, null, null, null);
    }

    private static Component component(Bom bom, String name) {
        return bom.getComponents().stream().filter(c -> c.getName().startsWith(name)).findFirst().orElseThrow();
    }

    private static Component material(Bom bom, String name) {
        return bom.getComponents().stream()
                .filter(c -> c.getName().startsWith(name)
                        && c.getCryptoProperties().getRelatedCryptoMaterialProperties() != null)
                .findFirst().orElseThrow();
    }

    private static Component algorithmComponent(Bom bom, String name) {
        return bom.getComponents().stream()
                .filter(c -> c.getName().equals(name) && c.getCryptoProperties().getAlgorithmProperties() != null)
                .findFirst().orElseThrow();
    }

    @Test
    void keyMaterialIsItsAlgorithms() {
        final CryptoInventory.Builder b = CryptoInventory.builder();
        final CryptoAsset ec = b.asset("EC-secp256r1", algorithm(Primitive.PKE, "secp256r1"));
        final CryptoAsset ed = b.asset("Ed25519", algorithm(Primitive.SIGNATURE, "Edwards25519"));
        // equal type and size, for two algorithms: two keys, as CycloneDX's key example has a key per algorithm
        final CryptoAsset ecKey = b.asset("key", new RelatedMaterial(MaterialType.SECRET_KEY, null, ec, null));
        final CryptoAsset edKey = b.asset("key", new RelatedMaterial(MaterialType.SECRET_KEY, null, ed, null));
        final CryptoAsset salt = b.asset("salt", new RelatedMaterial(MaterialType.SALT, null, null));
        assertTrue(ecKey != edKey);
        final Bom bom = CbomWriter.toBom(b.build(), c -> List.of(), null);

        // named by type and algorithm, apart from the algorithm's component, linked to it in 1.7's field
        final Component ecKeyComponent = material(bom, "secret-key@EC-secp256r1");
        assertEquals("secret-key@EC-secp256r1", ecKeyComponent.getName());
        final List<RelatedCryptographicAsset> related = ecKeyComponent.getCryptoProperties()
                .getRelatedCryptoMaterialProperties().getRelatedCryptographicAssets();
        assertEquals(List.of("algorithm"), related.stream().map(RelatedCryptographicAsset::getType).toList());
        assertEquals(List.of(algorithmComponent(bom, "EC-secp256r1").getBomRef()),
                related.stream().map(RelatedCryptographicAsset::getRef).toList());
        assertEquals(algorithmComponent(bom, "Ed25519").getBomRef(), material(bom, "secret-key@Ed25519").getCryptoProperties()
                .getRelatedCryptoMaterialProperties().getRelatedCryptographicAssets().get(0).getRef());
        // nor as dependencies, as CycloneDX's CBOM guide models keys
        final String keyRef = ecKeyComponent.getBomRef();
        assertTrue(bom.getDependencies() == null || bom.getDependencies().stream().noneMatch(d -> d.getRef().equals(keyRef)));
        // the deprecated single link isn't written; material for no algorithm keeps its name and has no links
        assertNull(ecKeyComponent.getCryptoProperties().getRelatedCryptoMaterialProperties().getAlgorithmRef());
        final Component saltComponent = material(bom, "salt@");
        assertEquals("salt@" + saltComponent.getBomRef(), saltComponent.getName());
        assertNull(saltComponent.getCryptoProperties().getRelatedCryptoMaterialProperties().getRelatedCryptographicAssets());
    }

    @Test
    void limitsAreSaidWhereReachedAndInTheMetadata() {
        final CryptoInventory.Builder b = CryptoInventory.builder();
        final CryptoAsset sha = b.asset("SHA-256", algorithm(Primitive.HASH, null));
        final CodeLocation at = new CodeLocation(ArtifactCoordinates.jar("org.acme", "app", "1.0"), "org/acme/App.java",
                new MethodId("org.acme.App", "run", "()V"), 7,
                new MethodId("java.security.MessageDigest", "getInstance",
                        "(Ljava/lang/String;)Ljava/security/MessageDigest;"));
        b.occurrence(sha, at, AssetOccurrence.Role.USE, new OccurrenceMarks(false, List.of(), List.of("calls-down")));
        b.limits(Limits.defaults().with(Limit.CALLS_DOWN, 5));
        final Bom bom = CbomWriter.toBom(b.build(), c -> List.of(), null);

        final Component c = algorithmComponent(bom, "SHA-256");
        final String ref = c.getEvidence().getOccurrences().get(0).getBomRef();
        assertEquals(List.of(ref + " calls-down"), values(c.getProperties(), "cryptid:limited-by"));
        final List<String> used = values(bom.getMetadata().getProperties(), "cryptid:limits");
        assertEquals(Limit.values().length, used.size());
        assertTrue(used.contains("calls-down 5") && used.contains("constants-per-value 32"), used.toString());
    }

    private static List<String> values(List<Property> properties, String name) {
        return properties.stream().filter(p -> p.getName().equals(name)).map(Property::getValue).toList();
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
