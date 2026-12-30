package io.github.aloubyansky.cryptid.reach;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.aloubyansky.cryptid.AnalysisInput;
import io.github.aloubyansky.cryptid.AnalysisOptions;
import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.AssetOccurrence.Reach;
import io.github.aloubyansky.cryptid.AssetOccurrence.Reachability;
import io.github.aloubyansky.cryptid.CodeLocation;
import io.github.aloubyansky.cryptid.EntryPoint;
import io.github.aloubyansky.cryptid.InputArtifact;
import io.github.aloubyansky.cryptid.MethodId;
import io.github.aloubyansky.cryptid.NoEntryPointsException;
import io.github.aloubyansky.cryptid.TestJars;
import io.github.aloubyansky.cryptid.program.Program;
import io.github.aloubyansky.cryptid.spec.EntryPointSpecs;
import io.github.aloubyansky.cryptid.spec.Specs;
import io.github.aloubyansky.cryptid.util.Parallel;

/** What can run of an application whose library is missing: {@code start} calls {@code used} and {@code broken}. */
class ProgramReachTest {

    private static final ArtifactCoordinates APP = ArtifactCoordinates.jar("org.acme", "app", "1.0");
    private static final EntryPoint START = EntryPoint.builder(method("start"), "custom").build();

    @TempDir
    static Path tmp;

    private static EntryPointSpecs specs;
    private static Program program;

    @BeforeAll
    static void read() throws Exception {
        final Path lib = TestJars.compile(tmp, "lib", Map.of("lib/Base.java", """
                package lib;
                public class Base {
                }
                """), null);
        final Path app = TestJars.compile(tmp, "app", Map.of("app/App.java", """
                package app;
                public class App {
                    static void start() {
                        used();
                        Broken.broken();
                    }
                    static void used() {
                    }
                    static void unused() {
                    }
                }
                """, "app/Broken.java", """
                package app;
                class Broken extends lib.Base {
                    static void broken() {
                    }
                }
                """), lib);
        specs = Specs.load().entryPoints();
        program = Program.read(List.of(InputArtifact.builder(APP, app).build()), specs.annotationTypes(), new Parallel(1));
    }

    @AfterAll
    static void close() throws Exception {
        program.close();
    }

    private static MethodId method(String name) {
        return new MethodId("app.App", name, "()V");
    }

    private static CodeLocation in(ArtifactCoordinates artifact, String className, String name) {
        return new CodeLocation(artifact, className + ".java", new MethodId("app." + className, name, "()V"), 1, null);
    }

    private static ProgramReach reach(boolean reachability, EntryPoint... entryPoints) {
        final AnalysisInput.Builder input = AnalysisInput.builder();
        for (EntryPoint e : entryPoints) {
            input.entryPoint(e);
        }
        return ProgramReach.of(program, input.build(), AnalysisOptions.builder().reachability(reachability).build(), specs,
                List.of());
    }

    @Test
    void reachesFromSuppliedEntryPoints() {
        final ProgramReach reach = reach(true, START);
        assertTrue(reach.isKnown());
        assertEquals(List.of(START), reach.entryPoints());
        final Reach used = reach.at(in(APP, "App", "used"));
        assertEquals(Reachability.REACHED, used.reachability());
        assertEquals(List.of(START), used.reachedBy());
        assertEquals(List.of(method("start"), method("used")), used.path());
        assertEquals(Reach.NOT_REACHED, reach.at(in(APP, "App", "unused")));
        // code in no artifact
        assertEquals(Reach.UNKNOWN, reach.at(in(null, "App", "used")));
    }

    /** Called, but its class can't be loaded without its superclass. */
    @Test
    void doesNotReachWhatCannotRun() {
        final ProgramReach reach = reach(true, START);
        assertEquals(List.of("lib.Base"), reach.missingFor(in(APP, "Broken", "broken")));
        assertEquals(Reach.NOT_REACHED, reach.at(in(APP, "Broken", "broken")));
        assertNull(reach.missingFor(in(APP, "App", "used")));
    }

    /** Turned off, reachability is unknown and needs no entry points, but what can't run is still known. */
    @Test
    void turnedOff() {
        final ProgramReach reach = reach(false);
        assertFalse(reach.isKnown());
        assertEquals(List.of(), reach.entryPoints());
        assertEquals(Reach.UNKNOWN, reach.at(in(APP, "App", "used")));
        assertEquals(List.of("lib.Base"), reach.missingFor(in(APP, "Broken", "broken")));
        assertEquals(List.of(START), reach(false, START).entryPoints());
    }

    @Test
    void failsWithoutEntryPoints() {
        assertThrows(NoEntryPointsException.class, () -> reach(true));
    }
}
