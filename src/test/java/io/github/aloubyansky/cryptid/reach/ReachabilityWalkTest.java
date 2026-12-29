package io.github.aloubyansky.cryptid.reach;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.EntryPoint;
import io.github.aloubyansky.cryptid.InputArtifact;
import io.github.aloubyansky.cryptid.MethodId;
import io.github.aloubyansky.cryptid.TestJars;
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
            final ReachabilityWalk walk = new ReachabilityWalk(program.calls(), program.classes(),
                    List.of(entryPoint("org.acme.Main", "main", "([Ljava/lang/String;)V")), callbacks);
            assertEquals(List.of("main", "doRename"),
                    walk.walk(Set.of()).entryPoints().stream().map(e -> e.method().name()).toList());
        }
    }
}
