package io.github.aloubyansky.cryptid.jca;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Set;

import javax.tools.ToolProvider;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.aloubyansky.cryptid.bytecode.Analyzer;

/** A provider's registrations read from bytecode. */
class ProviderRegistrationsTest {

    private static final String PROVIDER = """
            package org.acme;

            import java.security.Provider;

            public final class AcmeProvider extends Provider {
                private static final String PREFIX = "org.acme.spi.";

                public AcmeProvider() {
                    super("ACME", 1.0, "test");
                    put("MessageDigest.ACME-256", PREFIX + "Acme256");
                    cipher("AES", "Aes");
                    cipher("Blowfish", "Blowfish");
                    pss("SHA256", "MGF1");
                    pss("SHA256", "SHAKE128");
                }

                private void pss(String digest, String mgf) {
                    if (mgf.equals("MGF1")) {
                        put("Alg.Alias.Signature." + digest + "WITHRSASSA-PSS", digest + "WITHRSAAND" + mgf);
                    }
                    put("Signature." + digest + "WITHRSAAND" + mgf, PREFIX + "Pss");
                }

                private void cipher(String name, String spi) {
                    put("Cipher." + name, PREFIX + spi + "$ECB");
                    put("Alg.Alias.Cipher." + name.toLowerCase(), name);
                }
            }
            """;

    @TempDir
    Path tmp;

    /**
     * Keys built in a helper from its parameters resolve through its callers one at a time: AES
     * with its own class, not Blowfish's. Aliases point at the name they're registered for, and one
     * registered in an {@code if} on a parameter only for the callers passing the test, as Bouncy
     * Castle's {@code addPSSSignature} has it: the PSS alias for MGF1, not for SHAKE128.
     */
    @Test
    void readsServicesAndAliasesThroughCallers() throws Exception {
        final Path src = tmp.resolve("src/org/acme/AcmeProvider.java");
        Files.createDirectories(src.getParent());
        Files.writeString(src, PROVIDER);
        final Path classes = Files.createDirectories(tmp.resolve("classes"));
        // as Bouncy Castle is built: concatenation with StringBuilder, which the reading rebuilds;
        // invokedynamic concatenation of parameters isn't recorded (the backlog's concatenation recipes)
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "--release", "8", "-d", classes.toString(),
                src.toString()));
        final Analyzer analyzer = new Analyzer();
        analyzer.addClasses(classes);
        analyzer.recordGuards();
        final ProviderRegistrations.Registrations r = ProviderRegistrations.read(analyzer.analyze(), analyzer.classInfos());

        // the put call sites: one in the constructor, two in each helper
        assertEquals(5, r.sinks());
        assertEquals(Map.of(
                "MessageDigest.ACME-256", Set.of("org.acme.spi.Acme256"),
                "Cipher.AES", Set.of("org.acme.spi.Aes$ECB"),
                "Cipher.Blowfish", Set.of("org.acme.spi.Blowfish$ECB"),
                "Signature.SHA256WITHRSAANDMGF1", Set.of("org.acme.spi.Pss"),
                "Signature.SHA256WITHRSAANDSHAKE128", Set.of("org.acme.spi.Pss")), r.services());
        // all through the constructor, also those a helper it calls registers
        final Set<String> constructor = Set.of("org/acme/AcmeProvider.<init>()V");
        assertEquals(Map.of("org.acme.spi.Acme256", constructor, "org.acme.spi.Aes$ECB", constructor,
                "org.acme.spi.Blowfish$ECB", constructor, "org.acme.spi.Pss", constructor), r.registeredIn());
        assertEquals(Map.of("ALG.ALIAS.CIPHER.AES", "AES", "ALG.ALIAS.CIPHER.BLOWFISH", "Blowfish",
                "ALG.ALIAS.SIGNATURE.SHA256WITHRSASSA-PSS", "SHA256WITHRSAANDMGF1"), r.aliases());
        assertTrue(r.partial().isEmpty(), r.partial().toString());
    }
}
