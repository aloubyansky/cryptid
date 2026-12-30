package io.github.aloubyansky.cryptid.reach;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.EntryPoint;
import io.github.aloubyansky.cryptid.InputArtifact;
import io.github.aloubyansky.cryptid.MethodId;
import io.github.aloubyansky.cryptid.TestJars;
import io.github.aloubyansky.cryptid.program.CallGraph;
import io.github.aloubyansky.cryptid.program.Program;
import io.github.aloubyansky.cryptid.util.Parallel;

class ReachabilityWalkTest {

    private static final ArtifactCoordinates APP = ArtifactCoordinates.jar("org.acme", "app", "1");

    private static EntryPoint entryPoint(String className, String name, String descriptor) {
        return EntryPoint.builder(new MethodId(className, name, descriptor), EntryPoint.HTTP).artifact(APP).build();
    }

    /** A framework calls an abstract class's callback on its subclasses' objects, unless they override it. */
    @Test
    void anInheritedCallbackIsAnEntryPointOnceASubclassIsInstantiated(@TempDir Path dir) throws Exception {
        final Map<String, String> sources = new LinkedHashMap<>();
        sources.put("org/acme/Item.java", """
                package org.acme;
                public abstract class Item {
                    public void doRename() {}
                    public void doDelete() {}
                }
                """);
        sources.put("org/acme/Job.java",
                "package org.acme; public class Job extends Item { @Override public void doDelete() {} }");
        sources.put("org/acme/Unused.java", "package org.acme; public class Unused { public void doNothing() {} }");
        sources.put("org/acme/Main.java",
                "package org.acme; public class Main { public static void main(String[] args) { new Job(); } }");
        final Path jar = TestJars.compile(dir, "app", sources, null);
        final Map<String, List<EntryPoint>> callbacks = Map.of(
                "org/acme/Item",
                List.of(entryPoint("org.acme.Item", "doRename", "()V"), entryPoint("org.acme.Item", "doDelete", "()V")),
                "org/acme/Unused", List.of(entryPoint("org.acme.Unused", "doNothing", "()V")));
        try (Program program = Program.read(List.of(InputArtifact.builder(APP, jar).application(true).build()), Set.of(),
                new Parallel(1))) {
            final ReachabilityWalk walk = new ReachabilityWalk(program.graph(), program.classes(),
                    List.of(entryPoint("org.acme.Main", "main", "([Ljava/lang/String;)V")), callbacks);
            assertEquals(List.of("main", "doRename"),
                    walk.walk(Set.of()).entryPoints().stream().map(e -> e.method().name()).toList());
        }
    }

    /** As Jackson's {@code BeanDeserializerFactory.instance}: nothing else of the class is called by name. */
    @Test
    void readingAStaticFieldRunsItsClassesInitializer(@TempDir Path dir) throws Exception {
        assertEquals(Set.of("Factory.<clinit>", "Factory.<init>", "Factory.create", "Base.<init>"), reachedFrom(dir, """
                abstract class Base { abstract void create(); }
                class Factory extends Base {
                    static final Base INSTANCE = new Factory();
                    void create() {}
                }
                public class Main { public static void main(String[] args) { Base b = Factory.INSTANCE; b.create(); } }
                """));
    }

    @Test
    void writingAStaticFieldRunsItsClassesInitializer(@TempDir Path dir) throws Exception {
        assertEquals(Set.of("Settings.<clinit>", "Settings.load"), reachedFrom(dir, """
                class Settings {
                    static int level = load();
                    static int load() { return 1; }
                }
                public class Main { public static void main(String[] args) { Settings.level = 2; } }
                """));
    }

    /** JVMS 5.5: only the class declaring the field is initialized, not the one the code names. */
    @Test
    void readingAnInheritedStaticFieldInitializesTheClassDeclaringIt(@TempDir Path dir) throws Exception {
        assertEquals(Set.of("Parent.<clinit>", "Parent.make"), reachedFrom(dir, """
                class Parent {
                    static Object shared = make();
                    static Object make() { return "parent"; }
                }
                class Child extends Parent {
                    static Object own = other();
                    static Object other() { return "child"; }
                }
                public class Main { public static void main(String[] args) { Object o = Child.shared; } }
                """));
    }

    /** The compiler copies a constant's value, so its class isn't touched. */
    @Test
    void usingAConstantRunsNoInitializer(@TempDir Path dir) throws Exception {
        assertEquals(Set.of(), reachedFrom(dir, """
                class Constants {
                    static final int SIZE = 16;
                    static Object other = make();
                    static Object make() { return "made"; }
                }
                public class Main { public static void main(String[] args) { int size = Constants.SIZE; } }
                """));
    }

    /** Two JARs with their own copies of a class: reading its field initializes the copy the reader sees. */
    @Test
    void readingAStaticFieldInitializesTheCopyTheReaderSees(@TempDir Path dir) throws Exception {
        final String shared = "package org.acme; public class Shared { public static Object value = %1$s();"
                + " static Object %1$s() { return \"%1$s\"; } }";
        final Path app = TestJars.compile(dir, "app", Map.of(
                "org/acme/Shared.java", shared.formatted("ours"),
                "org/acme/Main.java",
                "package org.acme; public class Main { public static void main(String[] a) { Object o = Shared.value; } }"),
                null);
        final Path lib = TestJars.compile(dir, "lib", Map.of("org/acme/Shared.java", shared.formatted("theirs")), null);
        final ArtifactCoordinates library = ArtifactCoordinates.jar("org.acme", "lib", "1");
        // the library first, so that its copy is the class table's first
        try (Program program = Program.read(List.of(InputArtifact.builder(library, lib).build(),
                InputArtifact.builder(APP, app).application(true).build()), Set.of(), new Parallel(1))) {
            final CallGraph graph = program.graph();
            final ReachabilityWalk walk = new ReachabilityWalk(graph, program.classes(),
                    List.of(entryPoint("org.acme.Main", "main", "([Ljava/lang/String;)V")), Map.of());
            walk.walk(Set.of());
            assertTrue(walk.isReached(graph.method(APP.path(), "org/acme/Shared.ours()Ljava/lang/Object;")));
            assertFalse(walk.isReached(graph.method(library.path(), "org/acme/Shared.theirs()Ljava/lang/Object;")));
        }
    }

    /** The methods reached from {@code Main.main}, besides {@code Main}'s own, as {@code Class.method}. */
    private static Set<String> reachedFrom(Path dir, String source) throws Exception {
        final Path jar = TestJars.compile(dir, "app", Map.of("org/acme/Main.java", "package org.acme;\n" + source), null);
        try (Program program = Program.read(List.of(InputArtifact.builder(APP, jar).application(true).build()), Set.of(),
                new Parallel(1))) {
            final CallGraph graph = program.graph();
            final ReachabilityWalk walk = new ReachabilityWalk(graph, program.classes(),
                    List.of(entryPoint("org.acme.Main", "main", "([Ljava/lang/String;)V")), Map.of());
            walk.walk(Set.of());
            final Set<String> reached = new TreeSet<>();
            for (int m = 0; m < graph.methodCount(); m++) {
                final String key = graph.methodKey(m);
                if (walk.isReached(m) && !key.startsWith("org/acme/Main.")) {
                    reached.add(key.substring("org/acme/".length(), key.indexOf('(')));
                }
            }
            return reached;
        }
    }
}
