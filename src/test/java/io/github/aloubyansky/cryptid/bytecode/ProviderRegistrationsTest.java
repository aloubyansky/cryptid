package io.github.aloubyansky.cryptid.bytecode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Set;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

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
     * with its own class, not Blowfish's. Aliases point at the name they're registered for.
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
        final ProviderRegistrations.Registrations r = ProviderRegistrations.read(analyzer.analyze(), analyzer.classInfos());

        // the put call sites: one in the constructor, two in the helper
        assertEquals(3, r.sinks());
        assertEquals(Map.of(
                "MessageDigest.ACME-256", Set.of("org.acme.spi.Acme256"),
                "Cipher.AES", Set.of("org.acme.spi.Aes$ECB"),
                "Cipher.Blowfish", Set.of("org.acme.spi.Blowfish$ECB")), r.services());
        assertEquals(Map.of("ALG.ALIAS.CIPHER.AES", "AES", "ALG.ALIAS.CIPHER.BLOWFISH", "Blowfish"), r.aliases());
        assertTrue(r.partial().isEmpty(), r.partial().toString());
    }
}
