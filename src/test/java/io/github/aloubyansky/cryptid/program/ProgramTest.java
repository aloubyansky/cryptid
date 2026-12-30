package io.github.aloubyansky.cryptid.program;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.InputArtifact;
import io.github.aloubyansky.cryptid.TestJars;
import io.github.aloubyansky.cryptid.util.Parallel;

class ProgramTest {

    private static ArtifactCoordinates c(String a) {
        return ArtifactCoordinates.jar("org.acme", a, "1.0");
    }

    private static InputArtifact in(String a, List<ArtifactCoordinates> deps) {
        return InputArtifact.builder(c(a), Path.of(a + ".jar")).dependencies(deps).build();
    }

    private static final Map<ArtifactCoordinates, InputArtifact> ARTIFACTS = List.of(
            in("app", List.of(c("b"), c("c"))),
            in("b", List.of(c("d"), c("missing"))),
            in("c", List.of(c("d"), c("app"))),
            in("d", List.of()),
            in("unknown", null)).stream().collect(Collectors.toMap(InputArtifact::coordinates, Function.identity()));

    private static List<String> preference(String artifact) {
        return Program.preference(ARTIFACTS.get(c(artifact)), ARTIFACTS);
    }

    @Test
    void ownCopyThenDependenciesBreadthFirst() {
        assertEquals(List.of("org.acme/app/1.0", "org.acme/b/1.0", "org.acme/c/1.0", "org.acme/d/1.0"), preference("app"));
        assertEquals(List.of("org.acme/c/1.0", "org.acme/d/1.0", "org.acme/app/1.0", "org.acme/b/1.0"), preference("c"));
        assertEquals(List.of("org.acme/d/1.0"), preference("d"));
    }

    @Test
    void unknownDependenciesPreferOnlyTheArtifactItself() {
        assertEquals(List.of("org.acme/unknown/1.0"), preference("unknown"));
    }

    @Test
    void readsClassesAndCalls(@TempDir Path dir) throws Exception {
        final Path lib = TestJars.compile(dir, "lib", Map.of("org/acme/Lib.java", """
                package org.acme;
                public class Lib {
                    public static void call() {
                    }
                }
                """), null);
        final Path app = TestJars.compile(dir, "app", Map.of("org/acme/App.java", """
                package org.acme;
                public class App {
                    void run() {
                        Lib.call();
                    }
                }
                """), lib);
        try (Program program = Program.read(List.of(InputArtifact.builder(c("app"), app).application(true).build(),
                InputArtifact.builder(c("lib"), lib).build()), Set.of(), new Parallel(2))) {
            assertEquals(Set.of("org/acme/App", "org/acme/Lib"), program.classNames());
            // <init> and run, <init> and call
            assertEquals(4, program.graph().methodCount());
            final int run = program.graph().method("org.acme/app/1.0", "org/acme/App.run()V");
            final int call = program.graph().method("org.acme/lib/1.0", "org/acme/Lib.call()V");
            assertEquals(List.of(run), Arrays.stream(program.graph().callers(call)).boxed().toList());
            assertEquals(1, program.artifact("org.acme/app/1.0").declarations().classes().size());
            assertEquals(0, program.artifact("org.acme/lib/1.0").declarations().classes().size());
        }
    }

    /** An artifact that can't be read stays among the artifacts, for its scan to fail, without classes. */
    @Test
    void keepsAnArtifactItCannotRead(@TempDir Path dir) throws Exception {
        final Path broken = Files.writeString(dir.resolve("broken.jar"), "not a JAR");
        try (Program program = Program.read(List.of(InputArtifact.builder(c("broken"), broken).build()), Set.of(),
                new Parallel(1))) {
            assertEquals(List.of(c("broken")), program.artifacts().stream().map(Program.Artifact::coordinates).toList());
            assertTrue(program.classNames().isEmpty());
            assertEquals(ArtifactDeclarations.NONE, program.artifacts().get(0).declarations());
        }
    }

    /** Artifacts differing in their type only have one path, but each is analyzed. */
    @Test
    void keepsArtifactsWithOnePath(@TempDir Path dir) throws Exception {
        final Path jar = TestJars.compile(dir, "a", Map.of("org/acme/A.java", "package org.acme; class A { }"), null);
        final ArtifactCoordinates war = new ArtifactCoordinates("org.acme", "a", null, "war", "1.0");
        assertEquals(c("a").path(), war.path());
        try (Program program = Program.read(List.of(InputArtifact.builder(c("a"), jar).build(),
                InputArtifact.builder(war, jar).build()), Set.of(), new Parallel(1))) {
            assertEquals(List.of(c("a"), war), program.artifacts().stream().map(Program.Artifact::coordinates).toList());
        }
    }

    /** Of artifacts with one path, the last can't be read: the others' uses of static fields are known all the same. */
    @Test
    void readsStaticFieldsOfAnArtifactSharingItsPathWithAnUnreadableOne(@TempDir Path dir) throws Exception {
        final Path jar = TestJars.compile(dir, "a", Map.of("org/acme/A.java", """
                package org.acme;
                class A {
                    static Object get() {
                        return Holder.VALUE;
                    }
                }
                class Holder {
                    static final Object VALUE = new Object();
                }
                """), null);
        final Path broken = Files.writeString(dir.resolve("broken.war"), "not a JAR");
        final ArtifactCoordinates war = new ArtifactCoordinates("org.acme", "a", null, "war", "1.0");
        try (Program program = Program.read(List.of(InputArtifact.builder(c("a"), jar).build(),
                InputArtifact.builder(war, broken).build()), Set.of(), new Parallel(1))) {
            final CallGraph graph = program.graph();
            final int[] initialized = graph.initialized(graph.method(c("a").path(), "org/acme/A.get()Ljava/lang/Object;"));
            assertEquals(List.of("org/acme/Holder"), Arrays.stream(initialized).mapToObj(graph::typeName).toList());
        }
    }
}
