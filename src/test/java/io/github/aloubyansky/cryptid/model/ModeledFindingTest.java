package io.github.aloubyansky.cryptid.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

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
import com.ibm.mapper.model.functionality.Encrypt;
import com.ibm.mapper.model.mode.CBC;
import com.ibm.mapper.utils.DetectionLocation;

import io.github.aloubyansky.cryptid.CryptoAssetProperties;

/** A finding's nodes as parts, the way sonar-cryptography's output made components of them. */
class ModeledFindingTest {

    private static DetectionLocation at(int line) {
        return new DetectionLocation("App.java", line, 0, List.of("javax.crypto.Cipher#getInstance"), null);
    }

    @Test
    void algorithmsOfEqualNameAreOnePartAndMaterialIsEach() {
        final AES first = new AES(at(10));
        first.put(new Encrypt(at(10)));
        final AES second = new AES(at(20));
        final ModeledFinding parts = ModeledFinding.of(List.of(first, second), Map.of());
        assertEquals(1, parts.assets.size());
        final ModeledFinding.Asset aes = parts.assets.get(0);
        // the first's properties, both occurrences
        assertEquals(List.of(CryptoAssetProperties.CryptoFunction.ENCRYPT), aes.functions);
        assertEquals(List.of(10, 20), aes.occurrences.stream().map(ModeledFinding.Occurrence::line).toList());
    }

    @Test
    void aKeysFunctionsAndLengthAreItsAlgorithms() {
        final AES aes = new AES(at(10));
        final SecretKey key = new SecretKey(aes);
        key.put(new Encrypt(at(10)));
        key.put(new KeyLength(256, at(10)));
        final ModeledFinding parts = ModeledFinding.of(List.<INode> of(key), Map.of());
        final ModeledFinding.Asset material = parts.assets.stream().filter(p -> p.kind == ModeledFinding.Kind.MATERIAL)
                .findFirst()
                .orElseThrow();
        assertEquals("secret-key", material.name);
        assertEquals(CryptoAssetProperties.MaterialType.SECRET_KEY, material.materialType);
        assertEquals(256, material.size);
        final ModeledFinding.Asset algorithm = material.dependsOn.get(0);
        assertEquals(List.of(CryptoAssetProperties.CryptoFunction.ENCRYPT), algorithm.functions);
        assertEquals("256", algorithm.parameterSet);
        // the function moved, the length was copied
        assertTrue(key.hasChildOfType(Encrypt.class).isEmpty());
        assertTrue(key.hasChildOfType(KeyLength.class).isPresent());
    }

    /**
     * A key pair's keys share their key's map of children ({@code PublicKey(Key)} and {@code
     * PrivateKey(Key)}, as {@code AssetAssembler.withKeys} makes them): the first key's length,
     * copied under the algorithm, is found there by the second, and both come out equal, of one
     * algorithm.
     */
    @Test
    void keysSharingTheirChildrenComeOutEqual() {
        final RSA rsa = new RSA(PublicKeyEncryption.class, at(10));
        final Key key = new Key(rsa);
        key.put(new KeyLength(2048, at(10)));
        final ModeledFinding parts = ModeledFinding.of(List.of(new PublicKey(key), new PrivateKey(key)), Map.of());
        final List<ModeledFinding.Asset> keys = parts.assets.stream().filter(p -> p.kind == ModeledFinding.Kind.MATERIAL)
                .toList();
        assertEquals(List.of(CryptoAssetProperties.MaterialType.PUBLIC_KEY, CryptoAssetProperties.MaterialType.PRIVATE_KEY),
                keys.stream().map(p -> p.materialType).toList());
        keys.forEach(k -> assertEquals(2048, k.size, k.name));
        final List<ModeledFinding.Asset> algorithms = parts.assets.stream().filter(p -> p.kind == ModeledFinding.Kind.ALGORITHM)
                .toList();
        assertEquals(1, algorithms.size(), algorithms.toString());
        assertEquals("2048", algorithms.get(0).parameterSet);
    }

    /**
     * Children are walked by their kinds' names, not in their map's order, which follows classes'
     * identity hashes and so changes between runs: which of two equally named algorithms a finding
     * keeps mustn't (WildFly's Apache CXF {@code CryptoUtils}, one or two AES variants by run).
     */
    @Test
    void childrenInAFixedOrder() {
        final AES aes = new AES(at(10));
        aes.put(new KeyLength(256, at(10)));
        aes.put(new Encrypt(at(10)));
        aes.put(new CBC(at(10)));
        final List<String> kinds = ModeledFinding.children(aes).stream().map(n -> n.getKind().getName()).toList();
        assertEquals(kinds.stream().sorted().toList(), kinds);
    }
}
