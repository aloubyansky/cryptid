package io.github.aloubyansky.cryptid.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

import java.util.List;

import org.junit.jupiter.api.Test;

import com.ibm.engine.model.context.DigestContext;
import com.ibm.engine.model.context.KeyAgreementContext;
import com.ibm.engine.model.context.MacContext;
import com.ibm.engine.model.context.SignatureContext;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyAgreement;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.ProbabilisticSignatureScheme;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.DH;
import com.ibm.mapper.model.algorithms.RSAssaPSS;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.utils.DetectionLocation;

/** The kind an API's context gives what it creates, among those the node's class has. */
class ApiKindTest {

    private static final DetectionLocation AT = new DetectionLocation("App.java", 1, 0, List.of(), null);

    @Test
    void aKeyAgreementsDhIsAKeyAgreement() {
        final DH dh = new DH(AT);
        dh.put(new KeyLength(3072, AT));
        assertEquals(PublicKeyEncryption.class, dh.getKind());
        final INode node = CryptoAssetModeler.ofApi(dh, new KeyAgreementContext());
        assertSame(dh, node);
        assertEquals(KeyAgreement.class, node.getKind());
        // only the kind changes
        assertEquals(3072, ((KeyLength) node.hasChildOfType(KeyLength.class).orElseThrow()).getValue());
    }

    @Test
    void aSignaturesDhIsASignature() {
        assertEquals(Signature.class, CryptoAssetModeler.ofApi(new DH(AT), new SignatureContext()).getKind());
    }

    @Test
    void aKindOfTheApisStays() {
        final RSAssaPSS pss = new RSAssaPSS(AT);
        assertEquals(ProbabilisticSignatureScheme.class, pss.getKind());
        assertEquals(ProbabilisticSignatureScheme.class, CryptoAssetModeler.ofApi(pss, new SignatureContext()).getKind());
    }

    @Test
    void aKindTheClassHasntIsntGiven() {
        // SHA-256 isn't a MAC: inside an HMAC it's the MAC's digest
        assertEquals(MessageDigest.class, CryptoAssetModeler.ofApi(new SHA2(256, AT), new MacContext()).getKind());
        // and APIs without a kind of their own leave the node as it is
        assertEquals(PublicKeyEncryption.class, CryptoAssetModeler.ofApi(new DH(AT), new DigestContext()).getKind());
    }
}
