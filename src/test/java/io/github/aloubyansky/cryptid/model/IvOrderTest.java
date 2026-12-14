package io.github.aloubyansky.cryptid.model;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.IdentityHashMap;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.BlockCipher;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.functionality.Decapsulate;
import com.ibm.mapper.model.functionality.Decrypt;
import com.ibm.mapper.model.functionality.Digest;
import com.ibm.mapper.model.functionality.Encapsulate;
import com.ibm.mapper.model.functionality.Encrypt;
import com.ibm.mapper.model.functionality.Generate;
import com.ibm.mapper.model.functionality.KeyGeneration;
import com.ibm.mapper.model.functionality.Sign;
import com.ibm.mapper.model.functionality.Tag;
import com.ibm.mapper.model.functionality.Verify;
import com.ibm.mapper.utils.DetectionLocation;

/** IVs given to an algorithm under several functions are merged in the same order in every run. */
class IvOrderTest {

    private static DetectionLocation at(int line) {
        return new DetectionLocation("App.java", line, 0, List.of(), null);
    }

    /**
     * An algorithm's children are in a map keyed by class, whose order changes from run to run:
     * with ten of them, it's the order of their kinds' names by chance once in millions of runs.
     */
    @Test
    void ivsAreMergedInTheOrderOfTheirKinds() {
        final DetectionLocation root = at(0);
        final List<INode> functions = new ArrayList<>(List.of(new Verify(root), new Encrypt(root), new Tag(root),
                new Decrypt(root), new Sign(root), new Digest(root), new KeyGeneration(root), new Generate(root),
                new Encapsulate(root), new Decapsulate(root)));
        final Algorithm cipher = new Algorithm("cipher", BlockCipher.class, root);
        functions.forEach(cipher::put);
        functions.sort(Comparator.comparing(f -> f.getKind().getName()));
        final List<DetectionLocation> expected = new ArrayList<>();
        for (INode f : functions) {
            final DetectionLocation l = at(expected.size() + 1);
            f.put(new OwnModels.InitializationVector(l));
            expected.add(l);
        }

        AssetAssembler.oneIvPerAlgorithm(cipher, cipher, new IdentityHashMap<>());

        final List<OwnModels.InitializationVector> left = functions.stream()
                .flatMap(f -> f.getChildren().values().stream())
                .map(OwnModels.InitializationVector.class::cast).toList();
        assertEquals(1, left.size());
        assertEquals(expected, left.get(0).locations());
    }
}
