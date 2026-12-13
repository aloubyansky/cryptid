package io.github.aloubyansky.cryptid.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

import com.ibm.mapper.model.BlockSize;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.NodeOrigin;
import com.ibm.mapper.model.SecretKey;
import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.model.algorithms.Threefish;
import com.ibm.mapper.utils.DetectionLocation;

/** Sizes no code gave are taken out, so that the CBOM states only sizes found. */
class AssumedSizesTest {

    private static final DetectionLocation AT = new DetectionLocation("App.java", 1, 0, List.of(), null);

    @Test
    void anEnrichedKeyLengthAndAFixedBlockSizeGo() {
        // the enricher's default for any JCA AES, and the block size AES's class fixes
        final AES aes = new AES(AT);
        aes.put(new KeyLength(128, AT, NodeOrigin.ENRICHED));
        assertEquals(NodeOrigin.DEFAULT, aes.hasChildOfType(BlockSize.class).orElseThrow().getOrigin());
        assertEquals("AES-128", aes.asString());
        CryptoAssetModeler.withoutAssumedSizes(aes);
        assertTrue(aes.hasChildOfType(KeyLength.class).isEmpty());
        assertTrue(aes.hasChildOfType(BlockSize.class).isEmpty());
        assertEquals("AES", aes.asString());
    }

    @Test
    void sizesTheCodeGaveStay() {
        final AES aes = new AES(256, AT);
        CryptoAssetModeler.withoutAssumedSizes(aes);
        assertEquals(256, ((KeyLength) aes.hasChildOfType(KeyLength.class).orElseThrow()).getValue());
        // a block size given, unlike AES's, e.g. Threefish's state size
        final Threefish threefish = new Threefish(AT);
        threefish.put(new BlockSize(512, AT));
        CryptoAssetModeler.withoutAssumedSizes(threefish);
        assertEquals(512, ((BlockSize) threefish.hasChildOfType(BlockSize.class).orElseThrow()).getValue());
    }

    @Test
    void descendantsToo() {
        // a key's algorithm, where the enricher's default sits under the key
        final AES aes = new AES(AT);
        aes.put(new KeyLength(128, AT, NodeOrigin.ENRICHED));
        final INode key = new SecretKey(aes);
        CryptoAssetModeler.withoutAssumedSizes(key);
        final INode algorithm = key.getChildren().values().stream().filter(AES.class::isInstance).findFirst().orElseThrow();
        assertTrue(algorithm.hasChildOfType(KeyLength.class).isEmpty());
    }
}
