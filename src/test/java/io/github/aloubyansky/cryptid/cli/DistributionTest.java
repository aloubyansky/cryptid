package io.github.aloubyansky.cryptid.cli;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** What a file bundles: JARs at any depth, their coordinates, and every file's hash. */
class DistributionTest {

    @TempDir
    Path tmp;

    @Test
    void readsBundledJarsAtAnyDepth() throws Exception {
        final byte[] inner = zip(Map.of("META-INF/maven/org.acme/inner/pom.properties",
                "groupId=org.acme\nartifactId=inner\nversion=1.0\n".getBytes(StandardCharsets.UTF_8)));
        final byte[] outer = zip(Map.of("lib/inner.jar", inner, "a/A.class", new byte[] { 1, 2 }));
        final byte[] plain = zip(Map.of("b/B.class", new byte[] { 3 }));
        final byte[] license = "license".getBytes(StandardCharsets.UTF_8);
        final Map<String, byte[]> entries = new LinkedHashMap<>();
        entries.put("dist/lib/outer.jar", outer);
        entries.put("dist/lib/plain.jar", plain);
        entries.put("dist/LICENSE.txt", license);
        final Path file = tmp.resolve("dist.zip");
        Files.write(file, zip(entries));

        final Distribution d = Distribution.read(file, tmp.resolve("bundled"));
        assertEquals(List.of("dist/lib/outer.jar", "dist/lib/outer.jar!/lib/inner.jar", "dist/lib/plain.jar"),
                d.jars().stream().map(Distribution.Bundled::path).sorted().toList());
        final Distribution.Bundled innerJar = d.jar(sha256(inner));
        assertNotNull(innerJar);
        assertEquals(List.of("org.acme:inner:1.0"), innerJar.coordinates());
        assertEquals(List.of(), d.jar(sha256(plain)).coordinates());
        // extracted by content
        assertEquals(tmp.resolve("bundled").resolve(sha256(inner) + ".jar"), innerJar.file());
        assertTrue(Files.isRegularFile(innerJar.file()));
        // every file the distribution holds, and the distribution itself, has its hash known
        assertTrue(d.has(sha256(license)));
        assertTrue(d.has(sha256(Files.readAllBytes(file)).toUpperCase()));
        // a class inside a bundled JAR is that JAR's content, not a file of the distribution
        assertFalse(d.has(sha256(new byte[] { 1, 2 })));
        assertNull(d.jar(sha256(license)));
    }

    @Test
    void replacesOrLeavesOutClasses() throws Exception {
        final Path jar = Files.write(tmp.resolve("a.jar"),
                zip(Map.of("a/A.class", new byte[] { 1 }, "a/B.class", new byte[] { 2 }, "x.txt", new byte[] { 5 })));
        final Path changed = Files.write(tmp.resolve("changed.jar"), zip(Map.of("a/A.class", new byte[] { 3 })));
        assertEquals(Set.of("a/A.class", "a/B.class"), Distribution.classEntries(jar));
        final Path replaced = Distribution.replacing(jar, Set.of("a/A.class"), changed, tmp);
        assertEquals(replaced, Distribution.replacing(jar, Set.of("a/A.class"), changed, tmp));
        try (ZipFile z = new ZipFile(replaced.toFile())) {
            assertEquals(3, z.size());
            assertArrayEquals(new byte[] { 3 }, z.getInputStream(z.getEntry("a/A.class")).readAllBytes());
            assertArrayEquals(new byte[] { 2 }, z.getInputStream(z.getEntry("a/B.class")).readAllBytes());
        }
        assertEquals(Set.of("a/B.class"),
                Distribution.classEntries(Distribution.replacing(jar, Set.of("a/A.class"), null, tmp)));
    }

    private static byte[] zip(Map<String, byte[]> entries) throws IOException {
        final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ZipOutputStream out = new ZipOutputStream(bytes)) {
            for (Map.Entry<String, byte[]> e : entries.entrySet()) {
                out.putNextEntry(new ZipEntry(e.getKey()));
                out.write(e.getValue());
                out.closeEntry();
            }
        }
        return bytes.toByteArray();
    }

    private static String sha256(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }
}
