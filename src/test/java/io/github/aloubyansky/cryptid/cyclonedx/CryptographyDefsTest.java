package io.github.aloubyansky.cryptid.cyclonedx;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Optional;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

class CryptographyDefsTest {

    private final CryptographyDefs defs = CryptographyDefs.get();

    @Test
    void ellipticCurvesByTheirNameInTheRegistry() {
        assertEquals(Optional.of("secg/secp256r1"), defs.ellipticCurve("secp256r1"));
        assertEquals(Optional.of("secg/secp384r1"), defs.ellipticCurve("SECP384R1"));
        assertEquals(Optional.of("nist/P-256"), defs.ellipticCurve("P-256"));
        assertEquals(Optional.of("other/Curve25519"), defs.ellipticCurve("Curve25519"));
    }

    @Test
    void namesTheRegistryHasNotHaveNone() {
        // the registry names the curve of Ed25519 Ed25519, not Edwards25519: no equivalences of ours
        assertEquals(Optional.empty(), defs.ellipticCurve("Edwards25519"));
        assertEquals(Optional.empty(), defs.ellipticCurve(null));
    }

    @Test
    void everyGroupOfTheRegistry() {
        // no name is in two groups today; one that is would get none rather than a guess
        assertEquals(Optional.of("brainpool/brainpoolP256r1"), defs.ellipticCurve("brainpoolP256r1"));
    }

    @Test
    void algorithmFamiliesByTheVariantsPatterns() {
        assertEquals(Optional.of("AES"), defs.algorithmFamily("AES-128-CBC-PKCS5", "block-cipher"));
        assertEquals(Optional.of("HMAC"), defs.algorithmFamily("HMAC-SHA-256", "mac"));
        assertEquals(Optional.of("SHA-2"), defs.algorithmFamily("SHA-512", "hash"));
        assertEquals(Optional.of("EdDSA"), defs.algorithmFamily("Ed25519", "signature"));
    }

    @Test
    void aNameThatIsAFamilysIsThatFamily() {
        assertEquals(Optional.of("CAMELLIA"), defs.algorithmFamily("Camellia", "block-cipher"));
        // ChaCha's pattern matches ChaCha20 too
        assertEquals(Optional.of("ChaCha20"), defs.algorithmFamily("ChaCha20", "stream-cipher"));
    }

    @Test
    void thePrimitiveDecidesBetweenFamiliesWhosePatternsMatch() {
        assertEquals(Optional.of("RSASSA-PKCS1"), defs.algorithmFamily("RSA-PKCS1-1.5-SHA-256", "signature"));
        assertEquals(Optional.of("RSAES-PKCS1"), defs.algorithmFamily("RSA-PKCS1-1.5", "pke"));
        assertEquals(Optional.empty(), defs.algorithmFamily("RSA-PKCS1-1.5", null));
        // a single match stands whatever the primitive: the family is the algorithm's, not its use's
        assertEquals(Optional.of("CAST5"), defs.algorithmFamily("CAST5-GCM", "ae"));
    }

    @Test
    void primitivesTheMatchingVariantsAgreeOn() {
        assertEquals(Optional.of("kdf"), defs.primitive("PBKDF2"));
        assertEquals(Optional.of("signature"), defs.primitive("ECDSA-P256-SHA256"));
        assertEquals(Optional.of("key-agree"), defs.primitive("FFDH-3072"));
        // a family's name only: all its variants, here all block ciphers
        assertEquals(Optional.of("block-cipher"), defs.primitive("Serpent"));
        // ARIA's variants are block ciphers and authenticated encryption
        assertEquals(Optional.empty(), defs.primitive("ARIA"));
        assertEquals(Optional.empty(), defs.primitive("Kalyna-128"));
        assertEquals(Optional.empty(), defs.primitive(null));
    }

    @Test
    void namesNoPatternMatchHaveNone() {
        assertEquals(Optional.empty(), defs.algorithmFamily("DESede-CBC", "block-cipher"));
        assertEquals(Optional.empty(), defs.algorithmFamily("Kalyna-128", "block-cipher"));
        assertEquals(Optional.empty(), defs.algorithmFamily(null, null));
    }

    @Test
    void onlyFamiliesTheLibrarysSchemaAccepts() {
        // ANSI-KDF is in the registry, newer than the schema the CycloneDX library ships
        assertEquals(Optional.empty(), defs.algorithmFamily("ANSI-KDF-X9.42", "kdf"));
    }

    @Test
    void patterns() {
        final Pattern p = CryptographyDefs.pattern("AES[-(128|192|256)][-(ECB|CBC)][-{padding}]");
        assertTrue(p.matcher("AES").matches());
        assertTrue(p.matcher("AES-256-CBC-PKCS7").matches());
        // a placeholder takes any value, so AES-512 would match, as padding; a missing dash doesn't
        assertFalse(p.matcher("AES256").matches());
        assertTrue(CryptographyDefs.pattern("SHA-(512/224|256)").matcher("SHA-512/224").matches());
        assertTrue(CryptographyDefs.pattern("RSA-PKCS1-1.5[-{hashAlgorithm}]").matcher("RSA-PKCS1-1.5-SHA-256").matches());
        assertFalse(CryptographyDefs.pattern("RSA-PKCS1-1.5").matcher("RSA-PKCS1-105").matches());
    }

    @Test
    void prefixesCheckedBeforeMatching() {
        assertEquals("AES", CryptographyDefs.prefix("AES[-(128|192|256)]"));
        assertEquals("SHA-", CryptographyDefs.prefix("SHA-(224|256)"));
        assertEquals("ChaCha20-Poly1305", CryptographyDefs.prefix("ChaCha20-Poly1305"));
        assertEquals("", CryptographyDefs.prefix("{otherBlockCipher}"));
        // ECDH's: alternatives outside a group have no common start
        assertEquals("", CryptographyDefs.prefix("x25519|x448"));
        assertEquals("Ed", CryptographyDefs.prefix("Ed(25519|448)[(ph|ctx)]"));
        assertEquals(Optional.of("ECDH"), defs.algorithmFamily("x448", "key-agree"));
    }
}
