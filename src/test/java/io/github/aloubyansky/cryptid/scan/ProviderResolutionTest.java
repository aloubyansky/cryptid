package io.github.aloubyansky.cryptid.scan;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.github.aloubyansky.cryptid.bytecode.ProviderRegistrations;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** Names looked up in a provider's registrations as the JCA looks them up. */
class ProviderResolutionTest {

    private static final ProviderRegistrations.Registrations BC = new ProviderRegistrations.Registrations(0, Set.of(), Set.of(),
            Map.of(),
            Map.of("ALG.ALIAS.SECRETKEYFACTORY.PBKDF2WITHHMACSHA256", "PBKDF2WITHHMACSHA256",
                    "ALG.ALIAS.MESSAGEDIGEST.2.16.840.1.101.3.4.2.1", "SHA-256"),
            Map.of("Cipher.AES", Set.of("org.bouncycastle.jcajce.provider.symmetric.AES$ECB"),
                    "Cipher.AES/GCM", Set.of("org.bouncycastle.jcajce.provider.symmetric.AES$GCM"),
                    "SecretKeyFactory.PBKDF2WITHHMACSHA256", Set.of("org.bouncycastle.jcajce.provider.symmetric.PBEPBKDF2$PBKDF2withSHA256"),
                    "MessageDigest.SHA-256", Set.of("org.bouncycastle.jcajce.provider.digest.SHA256$Digest")));

    @Test
    void transformationsTryTheJcaForms() {
        // the most specific form registered wins
        assertEquals(List.of("org.bouncycastle.jcajce.provider.symmetric.AES$GCM"),
                ProviderResolution.lookup(BC, "Cipher", "AES/GCM/NoPadding"));
        assertEquals(List.of("org.bouncycastle.jcajce.provider.symmetric.AES$ECB"),
                ProviderResolution.lookup(BC, "Cipher", "AES/CBC/PKCS5Padding"));
        assertEquals(List.of("AES/GCM/NoPadding", "AES/GCM", "AES//NoPadding", "AES"),
                ProviderResolution.forms("Cipher", "AES/GCM/NoPadding"));
    }

    @Test
    void namesIgnoreCaseAndFollowAliases() {
        assertEquals(List.of("org.bouncycastle.jcajce.provider.symmetric.PBEPBKDF2$PBKDF2withSHA256"),
                ProviderResolution.lookup(BC, "SecretKeyFactory", "PBKDF2WithHmacSHA256"));
        assertEquals(List.of("org.bouncycastle.jcajce.provider.digest.SHA256$Digest"),
                ProviderResolution.lookup(BC, "MessageDigest", "2.16.840.1.101.3.4.2.1"));
        assertEquals(List.of(), ProviderResolution.lookup(BC, "Mac", "AES"));
    }
}
