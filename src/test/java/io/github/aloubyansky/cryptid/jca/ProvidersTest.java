package io.github.aloubyansky.cryptid.jca;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.aloubyansky.cryptid.AnalysisInput;
import io.github.aloubyansky.cryptid.AnalysisOptions;
import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.CodeLocation;
import io.github.aloubyansky.cryptid.EntryPoint;
import io.github.aloubyansky.cryptid.InputArtifact;
import io.github.aloubyansky.cryptid.MethodId;
import io.github.aloubyansky.cryptid.TestJars;
import io.github.aloubyansky.cryptid.program.Program;
import io.github.aloubyansky.cryptid.reach.ProgramReach;
import io.github.aloubyansky.cryptid.spec.EntryPointSpecs;
import io.github.aloubyansky.cryptid.spec.Specs;
import io.github.aloubyansky.cryptid.util.Parallel;

/** An application's provider and the JDK's both register {@code MessageDigest.X}, which {@code start} uses. */
class ProvidersTest {

    private static final ArtifactCoordinates APP = ArtifactCoordinates.jar("org.acme", "app", "1.0");
    private static final String SPI = "app.Digest";
    private static final ProviderRegistrations.Registrations OURS = registrations(SPI);
    private static final ProviderRegistrations.Registrations JDKS = registrations("sun.Digest");

    @TempDir
    static Path tmp;

    private static EntryPointSpecs specs;
    private static Program program;

    private final AtomicInteger jarReads = new AtomicInteger();
    private final AtomicInteger jdkReads = new AtomicInteger();
    private final Providers providers = new Providers(program, jar -> {
        jarReads.incrementAndGet();
        return OURS;
    }, () -> {
        jdkReads.incrementAndGet();
        return List.of(JDKS);
    });

    @BeforeAll
    static void read() throws Exception {
        final Path app = TestJars.compile(tmp, "app", Map.of("app/App.java", """
                package app;
                public class App {
                    static void start() {
                    }
                    static void unused() {
                    }
                }
                """, "app/Digest.java", """
                package app;
                class Digest {
                }
                """, "app/Ours.java", """
                package app;
                class Ours extends java.security.Provider {
                    Ours() {
                        super("Ours", "1", "");
                    }
                }
                """), null);
        specs = Specs.load().entryPoints();
        program = Program.read(List.of(InputArtifact.builder(APP, app).build()), specs.annotationTypes(), new Parallel(1));
    }

    @AfterAll
    static void close() throws Exception {
        program.close();
    }

    private static ProviderRegistrations.Registrations registrations(String className) {
        return new ProviderRegistrations.Registrations(1, Set.of(), Set.of(), Map.of(), Map.of(),
                Map.of("MessageDigest.X", Set.of(className)), Map.of());
    }

    private static CodeLocation in(String method) {
        return new CodeLocation(APP, "App.java", new MethodId("app.App", method, "()V"), 1, null);
    }

    private static ProgramReach reach(boolean reachability) {
        return ProgramReach.of(program,
                AnalysisInput.builder().entryPoint(EntryPoint.builder(in("start").method(), "custom").build()).build(),
                AnalysisOptions.builder().reachability(reachability).build(), specs, List.of());
    }

    private Served resolve(ProgramReach reach, ProviderInstall... installs) {
        return providers.resolve(List.of(new JcaUse("MessageDigest", Set.of("X"), Set.of(), in("start"))), List.of(installs),
                List.of(SPI, SPI), reach);
    }

    /** The JDK's providers serve first, and the JDK consulted is recorded. */
    @Test
    void theJdkServesFirst() {
        final Served served = resolve(reach(true), new ProviderInstall(false, in("start")));
        assertFalse(served.mayServe(SPI));
        assertEquals(Optional.of(JdkProviders.describe(null)), served.jdk());
    }

    /** Where reached code inserts a provider, the order isn't known, and the JDK's aren't consulted. */
    @Test
    void anInsertedProviderMayServe() {
        final Served served = resolve(reach(true), new ProviderInstall(true, in("start")));
        assertTrue(served.mayServe(SPI));
        assertFalse(served.mayServe("app.Other"));
        assertEquals(Optional.empty(), served.jdk());
        assertEquals(0, jdkReads.get());
        // inserting in code that isn't reached changes nothing
        assertFalse(resolve(reach(true), new ProviderInstall(true, in("unused"))).mayServe(SPI));
    }

    @Test
    void anyMayServeWithoutReachability() {
        assertSame(Served.UNKNOWN, resolve(reach(false)));
        assertTrue(Served.UNKNOWN.mayServe(SPI));
        assertEquals(0, jarReads.get());
    }

    /** Names and resolution share what is read. */
    @Test
    void readsRegistrationsOnce() throws Exception {
        assertEquals(List.of("X"), providers.names(new Parallel(1)).of("MessageDigest", "X"));
        resolve(reach(true));
        resolve(reach(true));
        assertEquals(1, jarReads.get());
        assertEquals(1, jdkReads.get());
    }
}
