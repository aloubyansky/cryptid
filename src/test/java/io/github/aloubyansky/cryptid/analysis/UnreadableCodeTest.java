package io.github.aloubyansky.cryptid.analysis;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.aloubyansky.cryptid.AnalysisInput;
import io.github.aloubyansky.cryptid.AnalysisOptions;
import io.github.aloubyansky.cryptid.ArtifactAnalysis;
import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.CryptoInventory;
import io.github.aloubyansky.cryptid.InputArtifact;
import io.github.aloubyansky.cryptid.TestJars;
import io.github.aloubyansky.cryptid.bytecode.Analyzer;
import io.github.aloubyansky.cryptid.bytecode.JarCache;
import io.github.aloubyansky.cryptid.spec.Specs;

/** A JAR with a method whose code can't be read fails alone, not the artifacts calling its methods. */
class UnreadableCodeTest {

    private static final ArtifactCoordinates BROKEN = coordinates("broken");
    private static final ArtifactCoordinates FIRST = coordinates("first");
    private static final ArtifactCoordinates SECOND = coordinates("second");

    @TempDir
    static Path dir;

    private static Path broken;
    private static Path first;
    private static Path second;

    @BeforeAll
    static void compile() throws IOException {
        broken = TestJars.compile(dir, "broken", Map.of("lib/Names.java", """
                package lib;
                public class Names {
                    public static String digest() { return "SHA-256"; }
                    public static int unreadable() { return 12345; }
                }
                """), null);
        first = TestJars.compile(dir, "first", Map.of("first/First.java", caller("first", "First")), broken);
        second = TestJars.compile(dir, "second", Map.of("second/Second.java", caller("second", "Second")), broken);
        corrupt(broken, "lib/Names.class");
    }

    private static ArtifactCoordinates coordinates(String name) {
        return ArtifactCoordinates.jar("org.acme", name, "1.0");
    }

    /** A class using an algorithm the broken JAR names, and one it names itself. */
    private static String caller(String pkg, String name) {
        return """
                package %s;
                import java.security.MessageDigest;
                public class %s {
                    public void theirs() throws Exception { MessageDigest.getInstance(lib.Names.digest()); }
                    public void own() throws Exception { MessageDigest.getInstance("SHA-512"); }
                }
                """.formatted(pkg, name);
    }

    /** Replaces the opcode of {@code sipush 12345} with one that doesn't exist. */
    private static void corrupt(Path jar, String entry) throws IOException {
        try (FileSystem fs = FileSystems.newFileSystem(jar)) {
            final Path file = fs.getPath(entry);
            final byte[] bytes = Files.readAllBytes(file);
            int at = -1;
            for (int i = 0; i + 2 < bytes.length; i++) {
                if (bytes[i] == 0x11 && bytes[i + 1] == 0x30 && bytes[i + 2] == 0x39) {
                    assertEquals(-1, at, "one sipush 12345");
                    at = i;
                }
            }
            assertTrue(at >= 0, "sipush 12345 found");
            bytes[at] = (byte) 0xfd;
            Files.write(file, bytes);
        }
    }

    @Test
    void failsAlone() throws IOException {
        final AnalysisInput input = AnalysisInput.builder().artifacts(List.of(
                InputArtifact.builder(BROKEN, broken).dependencies(List.of()).build(),
                InputArtifact.builder(FIRST, first).dependencies(List.of(BROKEN)).build(),
                InputArtifact.builder(SECOND, second).dependencies(List.of(BROKEN)).build())).build();
        final CryptoInventory inventory = new AnalysisRun(Specs.load(), null,
                AnalysisOptions.builder().threads(1).reachability(false).build(), input).run();

        assertEquals(Map.of(BROKEN, ArtifactAnalysis.Outcome.FAILED, FIRST, ArtifactAnalysis.Outcome.ANALYZED,
                SECOND, ArtifactAnalysis.Outcome.ANALYZED),
                inventory.artifacts().stream()
                        .collect(Collectors.toMap(ArtifactAnalysis::artifact, ArtifactAnalysis::outcome)));
        assertEquals(2, inventory.assets().stream().filter(a -> a.name().equals("SHA-512"))
                .mapToInt(a -> a.occurrences().size()).sum(), () -> inventory.assets().toString());
    }

    /** An analyzer is kept for later callers once it has read its JAR, so reading must fail, not a later question. */
    @Test
    void failsReadingTheJar() throws IOException {
        try (JarCache jars = new JarCache()) {
            final Analyzer analyzer = new Analyzer();
            assertThrows(RuntimeException.class, () -> analyzer.addJar(broken, jars));
        }
    }
}
