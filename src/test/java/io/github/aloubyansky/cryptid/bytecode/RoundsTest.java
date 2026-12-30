package io.github.aloubyansky.cryptid.bytecode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.function.Supplier;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

import javax.tools.ToolProvider;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.InputArtifact;
import io.github.aloubyansky.cryptid.program.JarCache;
import io.github.aloubyansky.cryptid.program.Programs;
import io.github.aloubyansky.cryptid.util.Parallel;

/** Asking and interpreting taking turns, as {@link DemandCallIndex} has them. */
class RoundsTest {

    private static final String SINK = "app/App.sink(Ljava/lang/String;)V";
    private static final String OTHER = "app/App.other(Ljava/lang/String;)V";
    private static final Parallel THREADS = new Parallel(2);

    private static DemandCallIndex index(JarCache cache, Path dir) throws Exception {
        final Path src = dir.resolve("App.java");
        Files.writeString(src, """
                package app;
                public class App {
                    static void sink(String s) {}
                    static void other(String s) {}
                    static void pass(String s) { sink(s); }
                    static void outer(String s) { pass(s); }
                    static void main() { outer("AES"); }
                    static void direct() { sink("DES"); }
                    static void apart() { other("RSA"); }
                }
                """);
        final Path classes = Files.createDirectories(dir.resolve("classes"));
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-d", classes.toString(), src.toString()));
        final Path jar = dir.resolve("app.jar");
        try (JarOutputStream out = new JarOutputStream(Files.newOutputStream(jar))) {
            out.putNextEntry(new JarEntry("app/App.class"));
            out.write(Files.readAllBytes(classes.resolve("app/App.class")));
            out.closeEntry();
        }
        return new DemandCallIndex(Programs.read(cache,
                List.of(InputArtifact.builder(new ArtifactCoordinates("g", "app", null, "jar", "1"), jar).build())), a -> null,
                (a, m) -> true);
    }

    private static Supplier<List<Object>> valuesOf(DemandCallIndex index, String method) {
        return () -> index.resolve(method, 1L).stream().map(Callers.Hit::value).sorted().toList();
    }

    /**
     * A value two callers up: open until each caller on the way is interpreted, and what was found
     * with one still missing isn't taken for the answer by who asks next.
     */
    @Test
    void openUntilAllItNeedsIsInterpreted(@TempDir Path dir) throws Exception {
        try (JarCache cache = new JarCache()) {
            final DemandCallIndex index = index(cache, dir);
            int rounds = 0;
            Optional<List<Object>> answer = index.ask(valuesOf(index, SINK));
            while (answer.isEmpty()) {
                assertEquals(Optional.empty(), index.ask(valuesOf(index, SINK)), "asked again before the round");
                assertEquals(rounds, index.rounds());
                assertTrue(index.round(THREADS));
                rounds++;
                answer = index.ask(valuesOf(index, SINK));
            }
            assertTrue(rounds > 1, "answered in " + rounds);
            assertEquals(List.of("AES", "DES"), answer.get());
            assertFalse(index.round(THREADS), "nothing left to interpret");
        }
    }

    /** A question with its answer isn't open for another asked before it that isn't answered. */
    @Test
    void openQuestionsLeaveOthersAnswered(@TempDir Path dir) throws Exception {
        try (JarCache cache = new JarCache()) {
            final DemandCallIndex index = index(cache, dir);
            assertEquals(Optional.empty(), index.ask(valuesOf(index, OTHER)));
            assertTrue(index.round(THREADS));
            final Optional<List<Object>> outer = index.ask(() -> {
                valuesOf(index, SINK).get();
                assertTrue(index.open());
                assertEquals(Optional.of(List.of("RSA")), index.ask(valuesOf(index, OTHER)));
                assertTrue(index.open(), "still open after the one within");
                return List.of();
            });
            assertEquals(Optional.empty(), outer);
        }
    }

    /** A failure from what isn't interpreted yet is no answer yet; one from final values is a failure. */
    @Test
    void failsOnlyOnFinalValues(@TempDir Path dir) throws Exception {
        try (JarCache cache = new JarCache()) {
            final DemandCallIndex index = index(cache, dir);
            final Supplier<Object> failing = () -> {
                index.resolve(OTHER, 1L);
                throw new IllegalArgumentException("boom");
            };
            assertEquals(Optional.empty(), index.ask(failing));
            assertTrue(index.round(THREADS));
            assertThrows(IllegalArgumentException.class, () -> index.ask(failing));
        }
    }
}
