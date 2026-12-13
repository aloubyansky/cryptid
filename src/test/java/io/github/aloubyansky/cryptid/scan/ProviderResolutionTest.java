package io.github.aloubyansky.cryptid.scan;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.AssetOccurrence;
import io.github.aloubyansky.cryptid.CodeLocation;
import io.github.aloubyansky.cryptid.MethodId;
import io.github.aloubyansky.cryptid.bytecode.ClassInfo;
import io.github.aloubyansky.cryptid.bytecode.Hierarchy;
import io.github.aloubyansky.cryptid.bytecode.ProviderRegistrations;
import io.github.aloubyansky.cryptid.detection.JcaUse;

/** Names looked up in a provider's registrations as the JCA looks them up. */
class ProviderResolutionTest {

    private static final ProviderRegistrations.Registrations BC = new ProviderRegistrations.Registrations(0, Set.of(), Set.of(),
            Map.of(),
            Map.of("ALG.ALIAS.SECRETKEYFACTORY.PBKDF2WITHHMACSHA256", "PBKDF2WITHHMACSHA256",
                    "ALG.ALIAS.MESSAGEDIGEST.2.16.840.1.101.3.4.2.1", "SHA-256"),
            Map.of("Cipher.AES", Set.of("org.bouncycastle.jcajce.provider.symmetric.AES$ECB"),
                    "Cipher.AES/GCM", Set.of("org.bouncycastle.jcajce.provider.symmetric.AES$GCM"),
                    "SecretKeyFactory.PBKDF2WITHHMACSHA256",
                    Set.of("org.bouncycastle.jcajce.provider.symmetric.PBEPBKDF2$PBKDF2withSHA256"),
                    "MessageDigest.SHA-256", Set.of("org.bouncycastle.jcajce.provider.digest.SHA256$Digest")));

    private static final String SPI = "org.bouncycastle.jcajce.provider.symmetric.PBEPBKDF2$PBKDF2withSHA256";

    /** The JDK's own provider registering the PBKDF2 name too, as SunJCE does. */
    private static final ProviderRegistrations.Registrations SUNJCE = new ProviderRegistrations.Registrations(0, Set.of(),
            Set.of(), Map.of(), Map.of(),
            Map.of("SecretKeyFactory.PBKDF2WithHmacSHA256", Set.of("com.sun.crypto.provider.PBKDF2Core$HmacSHA256")));

    private static ProviderResolution.Result resolve(Set<String> providers, List<ProviderRegistrations.Registrations> jdk) {
        final Hierarchy hierarchy = new Hierarchy(List.of("org.bouncycastle/bcprov/1"));
        hierarchy.add("org.bouncycastle/bcprov/1", Map.of(SPI.replace('.', '/'), new ClassInfo(null, List.of(), Set.of())));
        final CodeLocation at = new CodeLocation(ArtifactCoordinates.jar("org.acme", "app", "1"), "App.java",
                new MethodId("org.acme.App", "hash", "()V"), 7, new MethodId("javax.crypto.SecretKeyFactory", "getInstance",
                        "(Ljava/lang/String;)Ljavax/crypto/SecretKeyFactory;"));
        final JcaUse use = new JcaUse("SecretKeyFactory", Set.of("PBKDF2WithHmacSHA256"), providers, at);
        return ProviderResolution.resolve(List.of(use), Set.of(SPI),
                l -> new AssetOccurrence.Reach(AssetOccurrence.Reachability.REACHED, List.of(), List.of()), hierarchy,
                a -> Path.of("bcprov.jar"), jar -> BC, Set.of("SunJCE"), jdk);
    }

    /**
     * Without a provider argument, where the JDK's providers serve first, a name the JDK registers
     * is the JDK's: Bouncy Castle's class doesn't serve it. Where the order isn't known, or the use
     * names Bouncy Castle, it does.
     */
    @Test
    void theJdkServesFirstWhereProvidersAreAppended() {
        assertEquals(Set.of(), resolve(Set.of(), List.of(SUNJCE)).served());
        assertEquals(1, resolve(Set.of(), List.of(SUNJCE)).servedByJdk());
        assertEquals(Set.of(SPI), resolve(Set.of(), null).served());
        assertEquals(Set.of(SPI), resolve(Set.of("BC"), List.of(SUNJCE)).served());
        // a provider of the JDK's named: not Bouncy Castle's
        assertEquals(Set.of(), resolve(Set.of("SunJCE"), null).served());
    }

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
