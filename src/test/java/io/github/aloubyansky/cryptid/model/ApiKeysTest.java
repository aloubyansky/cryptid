package io.github.aloubyansky.cryptid.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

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

import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.ApiSpec;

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
    void typedKeysAndApisWithoutKeysStay() {
        final List<INode> untyped = List.of(rsaKey());
        assertSame(untyped, AssetAssembler.withKeys(untyped, List.of()));
        final List<INode> typed = List.of(new SecretKey(new AES(AT)));
        assertSame(typed, AssetAssembler.withKeys(typed, List.of("public-key", "private-key")));
    }

    @Test
    void keysAreCycloneDxKeyTypes() {
        assertThrows(IllegalArgumentException.class,
                () -> new ApiSpec("a.B#c()", false, "Jca", null, null, true, null, List.of(), List.of(),
                        List.of(), false, null, List.of("key-pair"), null, null));
    }
}
