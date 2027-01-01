package io.github.aloubyansky.cryptid.program;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeSet;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.InputArtifact;
import io.github.aloubyansky.cryptid.TestJars;
import io.github.aloubyansky.cryptid.util.Parallel;

/** What's recorded of a JAR when a program is read, and the class files read again over it. */
class JarIndexTest {

    private static final String SOURCE = """
            package org.acme;
            public class Table {
                private final String name;
                Table(String name) { this.name = name; }
                Table() { this("SHA-256"); }
                String name() { return name; }
                static final class Sub extends Table {
                    Sub() { super("MD5"); }
                }
                static Object use() throws Exception {
                    java.util.function.Supplier<Table> s = Sub::new;
                    return java.security.MessageDigest.getInstance(new Table().name());
                }
            }
            """;

    @TempDir
    Path dir;

    private static Program read(Path jar) throws Exception {
        return Program.read(List.of(InputArtifact.builder(ArtifactCoordinates.jar("org.acme", "app", "1.0"), jar).build()),
                Set.of(), new Parallel(1));
    }

    private static Set<String> dependencies(JarModels models, String method) {
        final Set<String> result = new LinkedHashSet<>();
        models.dependencies(method, result::add);
        return result;
    }

    @Test
    void answersFromTheProgramAsFromTheClassFiles() throws Exception {
        final Path jar = TestJars.compile(dir, "app", Map.of("org/acme/Table.java", SOURCE), null);
        try (Program program = read(jar); JarCache jars = new JarCache()) {
            final JarModels added = new JarModels();
            added.addJar(jar, jars);
            for (JarModels models : List.of(program.models(jar), added)) {
                final List<String> methods = new ArrayList<>();
                models.methods(null, methods::add);
                assertEquals(5, methods.size(), methods.toString());
                assertEquals(List.of("org/acme/Table.<init>(Ljava/lang/String;)V"), models.fieldWriters("org/acme/Table.name"));
                // the storing constructor, and those reaching it through this(...) and super(...)
                assertEquals(Set.of("org/acme/Table.<init>(Ljava/lang/String;)V", "org/acme/Table.<init>()V",
                        "org/acme/Table$Sub.<init>()V"), dependencies(models, "org/acme/Table.name()Ljava/lang/String;"));
                assertTrue(models.isExact("org/acme/Table.use()Ljava/lang/Object;"));
                assertTrue(models.isDispatchable("org/acme/Table.name()Ljava/lang/String;"));
                assertTrue(models.subclassOf("org/acme/Table$Sub", "org/acme/Table"));
                assertEquals(Set.of("org/acme/Table.use()Ljava/lang/Object;"), models.methodsCalling(
                        c -> c.isStatic() && c.owner().equals("java/security/MessageDigest")
                                && c.name().equals("getInstance")));
                // through a method reference
                assertEquals(Set.of("org/acme/Table.use()Ljava/lang/Object;"),
                        models.methodsCalling(c -> c.owner().equals("org/acme/Table$Sub") && c.name().equals("<init>")));
                assertNotNull(models.findMethod("org/acme/Table", "name()Ljava/lang/String;"));
                assertNull(models.classModel("org/acme/Other"));
            }
        }
    }

    /** A class not at the path of its name, e.g. of a repackaged application, is found again by its entry. */
    @Test
    void readsAClassAgainWhereItIs() throws Exception {
        final Path jar = TestJars.compile(dir, "app", Map.of("org/acme/Table.java", SOURCE), null);
        try (FileSystem fs = FileSystems.newFileSystem(jar)) {
            Files.createDirectories(fs.getPath("BOOT-INF/classes/org/acme"));
            Files.move(fs.getPath("org/acme/Table.class"), fs.getPath("BOOT-INF/classes/org/acme/Table.class"));
        }
        try (Program program = read(jar)) {
            final JarModels models = program.models(jar);
            assertTrue(models.hasClass("org/acme/Table"));
            assertFalse(models.hasClass("BOOT-INF/classes/org/acme/Table"));
            assertNotNull(models.findMethod("org/acme/Table", "name()Ljava/lang/String;"));
        }
    }

    /** All classes of a program in one, of a class in two JARs the first one's, each read from where it is. */
    @Test
    void oneIndexOfAllJars() throws Exception {
        final Path first = TestJars.compile(dir, "first", Map.of("org/acme/Both.java",
                "package org.acme; public class Both { static String alg; static void first() { alg = \"AES\"; } }"), null);
        final Path second = TestJars.compile(dir, "second", Map.of("org/acme/Both.java",
                "package org.acme; public class Both { static String alg; static void second() { alg = \"DES\"; } }",
                "org/acme/Table.java", SOURCE), null);
        try (FileSystem fs = FileSystems.newFileSystem(second)) {
            Files.createDirectories(fs.getPath("BOOT-INF/classes/org/acme"));
            Files.move(fs.getPath("org/acme/Table.class"), fs.getPath("BOOT-INF/classes/org/acme/Table.class"));
        }
        try (Program program = Program.read(
                List.of(InputArtifact.builder(ArtifactCoordinates.jar("org.acme", "first", "1.0"), first).build(),
                        InputArtifact.builder(ArtifactCoordinates.jar("org.acme", "second", "1.0"), second).build()),
                Set.of(), new Parallel(1))) {
            final JarModels models = program.models();
            final List<String> methods = new ArrayList<>();
            models.methods(Set.of("org/acme/Both"), methods::add);
            assertEquals(List.of("org/acme/Both.<init>()V", "org/acme/Both.first()V"), methods);
            assertEquals(List.of("org/acme/Both.first()V"), models.fieldWriters("org/acme/Both.alg"));
            assertNotNull(models.findMethod("org/acme/Both", "first()V"));
            assertNotNull(models.findMethod("org/acme/Table", "name()Ljava/lang/String;"));
            assertTrue(models.subclassOf("org/acme/Table$Sub", "org/acme/Table"));
        }
    }

    /** A method putting into a map isn't taken to put into one it only compares, or into one nothing can be put into. */
    @Test
    void mapsPutInto() throws Exception {
        final Path jar = TestJars.compile(dir, "maps", Map.of("org/acme/Maps.java", """
                package org.acme;
                import java.util.Collections;
                import java.util.HashMap;
                import java.util.Map;
                class Maps {
                    static Map<String, Object> compared;
                    static Map<String, Object> filled;
                    static void compares(Map<String, Object> m) {
                        if (m == compared) { m = new HashMap<>(); }
                        m.put("a", "b");
                    }
                    static void checks() { if (compared != null) { filled.put("a", "b"); } }
                    static void fills() { filled.put("a", "b"); }
                    static void startsEmpty(boolean b) {
                        Map<String, Object> m = Collections.EMPTY_MAP;
                        if (b) { m = new HashMap<>(); }
                        m.put("a", "b");
                    }
                }
                """), null);
        try (Program program = read(jar)) {
            final JarModels models = program.models();
            assertEquals(Set.of(), storing(models, "org/acme/Maps.compared"));
            assertEquals(Set.of("org/acme/Maps.checks()V", "org/acme/Maps.fills()V"), storing(models, "org/acme/Maps.filled"));
            assertEquals(Set.of(), storing(models, "java/util/Collections.EMPTY_MAP"));
        }
    }

    private static Set<String> storing(JarModels models, String field) {
        final Set<String> result = new TreeSet<>();
        models.storing(field, result::add);
        return result;
    }

    @Test
    void aProgramHasNoModelsOfAJarItCouldNotRead() throws Exception {
        final Path jar = Files.writeString(dir.resolve("broken.jar"), "not a JAR");
        try (Program program = read(jar)) {
            assertThrows(IllegalStateException.class, () -> program.models(jar));
        }
    }

    @Test
    void listsKeepDistinctNumbersInOrder() {
        final Random random = new Random(1);
        final IntList list = new IntList();
        // cleared and filled again, with few and with many numbers
        for (int size : new int[] { 5, 16, 17, 1000, 3, 40 }) {
            list.clear();
            final Set<Integer> expected = new LinkedHashSet<>();
            for (int i = 0; i < size * 3; i++) {
                final int n = random.nextInt(size * 2);
                list.addDistinct(n);
                expected.add(n);
            }
            assertArrayEquals(expected.stream().mapToInt(Integer::intValue).toArray(), list.toArray());
        }
    }
}
