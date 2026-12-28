package io.github.aloubyansky.cryptid.model;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.SecretKey;
import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.model.functionality.Encrypt;
import com.ibm.mapper.model.mode.CBC;
import com.ibm.mapper.utils.DetectionLocation;

import io.github.aloubyansky.cryptid.CryptoAssetProperties;

/** The algorithms read out of sonar-cryptography's nodes. */
class AlgorithmNodesTest {

    private static DetectionLocation at(int line) {
        return new DetectionLocation("App.java", line, 0, List.of("javax.crypto.Cipher#getInstance"), null);
    }

    @Test
    void algorithmsOfEqualNameAreOne() {
        final AES first = new AES(at(10));
        first.put(new Encrypt(at(10)));
        final List<AlgorithmNodes.Node> algorithms = AlgorithmNodes.of(List.of(first, new AES(at(20))));
        assertEquals(1, algorithms.size());
        // the first's properties
        assertEquals(Set.of(CryptoAssetProperties.CryptoFunction.ENCRYPT), algorithms.get(0).properties().functions());
    }

    @Test
    void aKeysFunctionsAndLengthAreItsAlgorithms() {
        final SecretKey key = new SecretKey(new AES(at(10)));
        key.put(new Encrypt(at(10)));
        key.put(new KeyLength(256, at(10)));
        final AlgorithmNodes.Node algorithm = AlgorithmNodes.of(List.<INode> of(key)).get(0);
        assertEquals(Set.of(CryptoAssetProperties.CryptoFunction.ENCRYPT), algorithm.properties().functions());
        assertEquals("256", algorithm.properties().parameterSet());
    }

    /**
     * Children are walked by their kinds' names, not in their map's order, which follows classes'
     * identity hashes and so changes between runs: which of two equally named algorithms is kept
     * mustn't (WildFly's Apache CXF {@code CryptoUtils}, one or two AES variants by run).
     */
    @Test
    void childrenInAFixedOrder() {
        final AES aes = new AES(at(10));
        aes.put(new KeyLength(256, at(10)));
        aes.put(new Encrypt(at(10)));
        aes.put(new CBC(at(10)));
        final List<String> kinds = AlgorithmNodes.children(aes).stream().map(n -> n.getKind().getName()).toList();
        assertEquals(kinds.stream().sorted().toList(), kinds);
    }
}
