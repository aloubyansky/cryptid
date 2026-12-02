package io.github.aloubyansky.cryptid.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.mapper.model.SecretKey;
import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.utils.DetectionLocation;
import com.ibm.output.cyclondx.CBOMOutputFile;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.ApiSpec;
import java.util.List;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.component.crypto.enums.AssetType;
import org.cyclonedx.model.component.crypto.enums.RelatedCryptoMaterialType;
import org.junit.jupiter.api.Test;

/** The keys an API gives, for an untyped key its context makes, and how they share its children. */
class ApiKeysTest {

    private static final DetectionLocation AT = new DetectionLocation("App.java", 1, 0, List.of(), null);

    private static Key rsaKey() {
        final Key key = new Key(new RSA(AT));
        key.put(new KeyLength(2048, AT));
        return key;
    }

    @Test
    void aKeyPairGeneratorsKeyIsAPublicAndAPrivateKey() {
        final RSA other = new RSA(AT);
        final List<INode> nodes = AssetAssembler.withKeys(List.of(rsaKey(), other), List.of("public-key", "private-key"));
        assertEquals(List.of(PublicKey.class, PrivateKey.class, RSA.class), nodes.stream().map(INode::getClass).toList());
        assertSame(other, nodes.get(2));
        // each with the key's algorithm and length: the same nodes, not copies, which would lose
        // what enriching named them
        for (INode key : nodes.subList(0, 2)) {
            assertEquals("RSA", key.hasChildOfType(PublicKeyEncryption.class).orElseThrow().asString());
            assertEquals(2048, ((KeyLength) key.hasChildOfType(KeyLength.class).orElseThrow()).getValue());
        }
        assertSame(nodes.get(0).hasChildOfType(PublicKeyEncryption.class).orElseThrow(),
                nodes.get(1).hasChildOfType(PublicKeyEncryption.class).orElseThrow());
    }

    @Test
    void theKeysShareOneMapOfChildren() {
        final List<INode> nodes = AssetAssembler.withKeys(List.of(rsaKey()), List.of("public-key", "private-key"));
        // PublicKey(Key) and PrivateKey(Key) take the key's map, so a change to one key is a change to both
        assertSame(nodes.get(0).getChildren(), nodes.get(1).getChildren());
        nodes.get(0).removeChildOfType(KeyLength.class);
        assertTrue(nodes.get(1).hasChildOfType(KeyLength.class).isEmpty());
    }

    @Test
    void theOutputChangingTheSharedChildrenGivesTwoEqualKeys() {
        // sonar-cryptography's output pushes a key's length down to its algorithm: on the shared map,
        // the second key must find it pushed and come out as the first
        final CBOMOutputFile output = new CBOMOutputFile();
        output.add(AssetAssembler.withKeys(List.of(rsaKey()), List.of("public-key", "private-key")));
        final Bom bom = output.getBom();
        final List<Component> keys = bom.getComponents().stream()
                .filter(c -> c.getCryptoProperties().getAssetType() == AssetType.RELATED_CRYPTO_MATERIAL).toList();
        assertEquals(List.of(RelatedCryptoMaterialType.PRIVATE_KEY, RelatedCryptoMaterialType.PUBLIC_KEY),
                keys.stream().map(c -> c.getCryptoProperties().getRelatedCryptoMaterialProperties().getType())
                        .sorted().toList());
        for (Component key : keys) {
            assertEquals(2048, key.getCryptoProperties().getRelatedCryptoMaterialProperties().getSize(), key.getName());
        }
        final List<Component> algorithms = bom.getComponents().stream()
                .filter(c -> c.getCryptoProperties().getAssetType() == AssetType.ALGORITHM).toList();
        assertEquals(1, algorithms.size(), () -> algorithms.stream().map(Component::getName).toList().toString());
        assertEquals("2048", algorithms.get(0).getCryptoProperties().getAlgorithmProperties().getParameterSetIdentifier());
    }

    @Test
    void typedKeysAndApisWithoutKeysStay() {
        final List<INode> untyped = List.of(rsaKey());
        assertSame(untyped, AssetAssembler.withKeys(untyped, List.of()));
        final List<INode> typed = List.of(new SecretKey(new AES(AT)));
        assertSame(typed, AssetAssembler.withKeys(typed, List.of("public-key", "private-key")));
    }

    @Test
    void keysAreCycloneDxKeyTypes() {
        assertThrows(IllegalArgumentException.class, () -> new ApiSpec("a.B#c()", false, "Jca", null, true, null, List.of(), List.of(),
                List.of(), false, null, List.of("key-pair"), null));
    }
}
