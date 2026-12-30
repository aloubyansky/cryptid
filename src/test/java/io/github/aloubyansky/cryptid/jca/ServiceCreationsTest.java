package io.github.aloubyansky.cryptid.jca;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.aloubyansky.cryptid.AnalysisInput;
import io.github.aloubyansky.cryptid.AnalysisOptions;
import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.AssetOccurrence.Reachability;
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

/**
 * Services of a library's own type, created from what a provider registered, as Elytron's {@code
 * PasswordFactory} does.
 */
class ServiceCreationsTest {

    private static final ArtifactCoordinates LIB = ArtifactCoordinates.jar("org.acme", "lib", "1");
    private static final ArtifactCoordinates APP = ArtifactCoordinates.jar("org.acme", "app", "1");

    @TempDir
    static Path tmp;

    private static EntryPointSpecs specs;
    private static Program program;
    private static ProgramReach reach;

    @BeforeAll
    static void read() throws Exception {
        final Path lib = TestJars.compile(tmp, "lib", Map.of("lib/Factory.java", """
                package lib;
                import java.security.Provider;
                public abstract class Factory {
                    public abstract void work();
                    /** The algorithm isn't known here, so any class registered for the type may be created. */
                    public static Factory any(Provider p, String algorithm) throws Exception {
                        Provider.Service s = p.getService("Factory", algorithm);
                        return s == null ? null : (Factory) s.newInstance(null);
                    }
                    public static Object one(Provider p) throws Exception {
                        return p.getService("Store", "one").newInstance(null);
                    }
                    /** Asks what there is, and creates nothing. */
                    public static boolean has(Provider p) {
                        return p.getService("Asked", "x") != null;
                    }
                    /** Names a type, but asks for the one it's given. */
                    public static Object given(Provider p, String type) throws Exception {
                        System.out.println("Given");
                        return p.getService(type, "x").newInstance(null);
                    }
                    public static Object unused(Provider p) throws Exception {
                        return p.getService("Unused", "x").newInstance(null);
                    }
                    public static Object otherwise(Provider p) throws Exception {
                        return p.getService("Other", "x").newInstance(null);
                    }
                }
                """, "lib/Base.java", """
                package lib;
                import java.security.Provider;
                /** Registers for its subclasses, as WildFlyElytronBaseProvider does. */
                public abstract class Base extends Provider {
                    protected Base(String name) {
                        super(name, "1", "");
                        service("Factory", "a", "lib.FactoryA");
                        service("Factory", "b", "lib.FactoryB");
                        service("Store", "one", "lib.StoreOne");
                        service("Store", "two", "lib.StoreTwo");
                        service("Asked", "x", "lib.Asked");
                        service("Given", "x", "lib.Given");
                        service("Unused", "x", "lib.Unused");
                    }
                    private void service(String type, String algorithm, String className) {
                        putService(new Provider.Service(this, type, algorithm, className, null, null));
                    }
                }
                """,
                "lib/FactoryA.java", "package lib; public class FactoryA extends Factory { public void work() {} }",
                "lib/FactoryB.java", "package lib; public class FactoryB extends Factory { public void work() {} }",
                "lib/Classes.java", """
                        package lib;
                        class StoreOne { StoreOne() {} }
                        class StoreTwo { StoreTwo() {} }
                        class Asked { Asked() {} }
                        class Given { Given() {} }
                        class Unused { Unused() {} }
                        """), null);
        final Path app = TestJars.compile(tmp, "app", Map.of("app/App.java", """
                package app;
                import java.security.Provider;
                public class App {
                    static void start(String algorithm) throws Exception {
                        Provider p = new Ours();
                        lib.Factory.any(p, algorithm).work();
                        lib.Factory.one(p);
                        lib.Factory.has(p);
                        lib.Factory.given(p, algorithm);
                        lib.Factory.otherwise(p);
                    }
                    /** Asks, but nothing instantiates a provider. */
                    static void without(Provider p) throws Exception {
                        lib.Factory.any(p, "a").work();
                    }
                }
                class Ours extends lib.Base {
                    Ours() {
                        super("Ours");
                    }
                }
                """, "app/Never.java", """
                package app;
                /** Never instantiated, unlike the other provider in this JAR. */
                class Never extends java.security.Provider {
                    Never() {
                        super("Never", "1", "");
                        putService(new java.security.Provider.Service(this, "Other", "x", "app.Other", null, null));
                    }
                }
                class Other { Other() {} }
                """), lib);
        specs = Specs.load().entryPoints();
        program = Program.read(List.of(InputArtifact.builder(APP, app).build(), InputArtifact.builder(LIB, lib).build()),
                specs.annotationTypes(), new Parallel(1));
        reach = reachFrom("start", "(Ljava/lang/String;)V");
    }

    @AfterAll
    static void close() throws Exception {
        program.close();
    }

    private static ProgramReach reachFrom(String method, String descriptor) throws Exception {
        final Providers providers = new Providers(program, j -> ProviderRegistrations.read(program.models(j)), List::of);
        return ProgramReach.of(program, AnalysisInput.builder()
                .entryPoint(EntryPoint.builder(new MethodId("app.App", method, descriptor), "custom").build()).build(),
                AnalysisOptions.builder().build(), specs, providers.creations(new Parallel(1)));
    }

    /** Those of the library's classes whose constructor or method is reached. */
    private static Set<String> reached(ProgramReach reach, String method, String... classes) {
        final Set<String> result = new TreeSet<>();
        for (String c : classes) {
            final ArtifactCoordinates artifact = c.startsWith("lib.") ? LIB : APP;
            if (reach.at(new CodeLocation(artifact, "", new MethodId(c, method, "()V"), 1, null))
                    .reachability() == Reachability.REACHED) {
                result.add(c);
            }
        }
        return result;
    }

    @Test
    void anUnknownAlgorithmMayBeAnyOfTheType() {
        assertEquals(Set.of("lib.FactoryA", "lib.FactoryB"), reached(reach, "<init>", "lib.FactoryA", "lib.FactoryB"));
        // a call on the abstract type runs the created classes' methods
        assertEquals(Set.of("lib.FactoryA", "lib.FactoryB"), reached(reach, "work", "lib.FactoryA", "lib.FactoryB"));
    }

    @Test
    void aKnownAlgorithmIsItsClassOnly() {
        assertEquals(Set.of("lib.StoreOne"), reached(reach, "<init>", "lib.StoreOne", "lib.StoreTwo"));
    }

    @Test
    void askingWithoutCreatingReachesNothing() {
        assertEquals(Set.of(), reached(reach, "<init>", "lib.Asked"));
    }

    /** Only the call's own argument says the type, not a string that happens to be in the method. */
    @Test
    void aTypeThatIsNotKnownReachesNothing() {
        assertEquals(Set.of(), reached(reach, "<init>", "lib.Given"));
    }

    @Test
    void aRequestNotReachedCreatesNothing() {
        assertEquals(Set.of(), reached(reach, "<init>", "lib.Unused"));
    }

    @Test
    void aProviderNotInstantiatedServesNothing() throws Exception {
        assertEquals(Set.of(), reached(reach, "<init>", "app.Other"));
        assertEquals(Set.of(), reached(reachFrom("without", "(Ljava/security/Provider;)V"), "<init>", "lib.FactoryA",
                "lib.FactoryB"));
    }

    /** The method creating the service calls its constructor. */
    @Test
    void thePathLeadsThroughTheRequest() {
        assertEquals(List.of("start", "any", "<init>"),
                reach.at(new CodeLocation(LIB, "", new MethodId("lib.FactoryA", "<init>",
                        "()V"), 1, null)).path().stream().map(MethodId::name).toList());
    }
}
