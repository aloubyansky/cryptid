package io.github.aloubyansky.cryptid.jca;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

class ServiceNamesTest {

    /** The random's class isn't known, but its name is. */
    private final ServiceNames names = new ServiceNames(List.of(new ProviderRegistrations.Registrations(1,
            Set.of("MessageDigest.SHA-1", "Alg.Alias.MessageDigest.SHA", "Cipher.AES", "KeyGenerator.AES",
                    "KeyPairGenerator.DSA", "SecureRandom.DEFAULT", "SSLContext.Default"),
            Set.of(), Map.of(), Map.of("ALG.ALIAS.MESSAGEDIGEST.SHA", "SHA-1"),
            Map.of("MessageDigest.SHA-1", Set.of("Sha1")), Map.of())));

    /** A name registered for other types only isn't one of a type; one nobody registers may be. */
    @Test
    void rejectsNamesOfOtherTypes() {
        assertTrue(names.rejects("Mac", "sha-1"));
        assertTrue(names.rejects("Mac", "SHA"), "an alias");
        assertTrue(names.rejects("KeyGenerator", "DSA"));
        assertFalse(names.rejects("KeyGenerator", "AES"));
        assertFalse(names.rejects("MessageDigest", "SHA"));
        assertFalse(names.rejects("Mac", "HmacCustom"));
        assertFalse(names.rejects("SecureRandom", "DEFAULT"));
    }

    /** A transformation is a cipher's, by its algorithm. */
    @Test
    void rejectsTransformationsButOfCiphers() {
        assertFalse(names.rejects("Cipher", "AES/GCM/NoPadding"));
        assertTrue(names.rejects("Mac", "AES/GCM/NoPadding"));
        assertTrue(names.rejects("Cipher", "DSA/ECB/NoPadding"));
        assertFalse(names.rejects("Cipher", "Custom/ECB/NoPadding"));
    }
}
