package io.github.aloubyansky.cryptid.analysis;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import java.util.stream.Stream;

import javax.tools.ToolProvider;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.aloubyansky.cryptid.jca.ProviderRegistrations;
import io.github.aloubyansky.cryptid.program.JarCache;
import io.github.aloubyansky.cryptid.program.JarModels;

/** Providers' registrations kept by JAR content. */
class RegistrationsCacheTest {

    private static final String PROVIDER = """
            package org.acme;

            public final class AcmeProvider extends java.security.Provider {
                public AcmeProvider() {
                    super("ACME", 1.0, "test");
                    put("MessageDigest.ACME-256", "org.acme.spi.Acme256");
                    put("Alg.Alias.MessageDigest.ACME", "ACME-256");
                }
            }
            """;

    @TempDir
    Path tmp;

    @Test
    void keepsAndReusesRegistrations() throws Exception {
        final Path jar = jar();
        final Path dir = tmp.resolve("registrations");
        try (JarCache jars = new JarCache()) {
            final ProviderRegistrations.Registrations first = new RegistrationsCache(dir, j -> models(j, jars)).read(jar);
            assertEquals(Map.of("MessageDigest.ACME-256", Set.of("org.acme.spi.Acme256")), first.services());
            final List<Path> files;
            try (Stream<Path> s = Files.list(dir)) {
                files = s.toList();
            }
            assertEquals(1, files.size(), files.toString());
            // read back from the file, equal to what was read from the JAR
            assertEquals(first, new RegistrationsCache(dir, j -> models(j, jars)).read(jar));
            // a damaged file is read from the JAR again, and replaced
            Files.writeString(files.get(0), "{");
            assertEquals(first, new RegistrationsCache(dir, j -> models(j, jars)).read(jar));
            assertTrue(Files.readString(files.get(0)).contains("ACME-256"));
        }
    }

    private Path jar() throws Exception {
        final Path src = tmp.resolve("src/org/acme/AcmeProvider.java");
        Files.createDirectories(src.getParent());
        Files.writeString(src, PROVIDER);
        final Path classes = Files.createDirectories(tmp.resolve("classes"));
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "--release", "8", "-d", classes.toString(),
                src.toString()));
        final Path jar = tmp.resolve("acme.jar");
        try (JarOutputStream out = new JarOutputStream(Files.newOutputStream(jar))) {
            out.putNextEntry(new JarEntry("org/acme/AcmeProvider.class"));
            out.write(Files.readAllBytes(classes.resolve("org/acme/AcmeProvider.class")));
            out.closeEntry();
        }
        return jar;
    }

    private static JarModels models(Path jar, JarCache jars) {
        final JarModels models = new JarModels();
        models.addJar(jar, jars);
        return models;
    }
}
