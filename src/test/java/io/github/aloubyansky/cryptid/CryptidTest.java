package io.github.aloubyansky.cryptid;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.aloubyansky.cryptid.ArtifactAnalysis.Outcome;

class CryptidTest {

    private static final ArtifactCoordinates LIB = ArtifactCoordinates.jar("org.acme", "lib", "1.0");
    private static final ArtifactCoordinates APP = ArtifactCoordinates.jar("org.acme", "app", "1.0");
    /** Options reporting every finding, without reachability: these inputs have no entry points. */
    private static final AnalysisOptions PRESENCE = AnalysisOptions.builder().reachability(false).build();

    @TempDir
    static Path jars;
    static Path lib;
    static Path app;
    static Cryptid cryptid;

    @BeforeAll
    static void compile() throws Exception {
        lib = TestJars.compile(jars, "lib", Map.of("org/acme/lib/Digests.java", """
                package org.acme.lib;
                import java.security.MessageDigest;
                public class Digests {
                    public static MessageDigest digest(String alg) throws Exception {
                        return MessageDigest.getInstance(alg);
                    }
                }
                """), null);
        app = TestJars.compile(jars, "app", Map.of("org/acme/app/App.java", """
                package org.acme.app;
                import org.acme.lib.Digests;
                public class App {
                    public void run() throws Exception {
                        Digests.digest("SHA-256");
                    }
                }
                """), lib);
        cryptid = Cryptid.builder().build();
    }

    private static AnalysisInput input(InputArtifact... artifacts) {
        return AnalysisInput.builder().artifacts(List.of(artifacts)).build();
    }

    private static AnalysisInput inputs() {
        return input(InputArtifact.builder(LIB, lib).dependencies(List.of()).build(),
                InputArtifact.builder(APP, app).dependencies(List.of(LIB)).build());
    }

    @Test
    void locatesAValuePassedInAtItsCaller() {
        final CryptoInventory inventory = cryptid.analyze(inputs(), PRESENCE);
        assertEquals(List.of(LIB, APP), inventory.artifacts().stream().map(ArtifactAnalysis::artifact).toList());
        assertTrue(inventory.artifacts().stream().allMatch(a -> a.outcome() == Outcome.ANALYZED),
                inventory.artifacts().toString());
        final CryptoAsset sha = inventory.assets().stream().filter(a -> a.name().equals("SHA256") || a.name().equals("SHA-256"))
                .findFirst().orElseThrow(() -> new AssertionError(inventory.assets()));
        final CodeLocation at = sha.occurrences().get(0).location();
        assertEquals(APP, at.artifact());
        assertEquals(new MethodId("org.acme.app.App", "run", "()V"), at.method());
        assertEquals("org.acme.lib.Digests", at.invokedMethod().className());
    }

    @Test
    void reusesCachedResultsUnlessRescan(@TempDir Path cache) {
        final Cryptid cached = Cryptid.builder().cacheDirectory(cache).build();
        final CryptoInventory first = cached.analyze(inputs(), PRESENCE);
        final CryptoInventory second = cached.analyze(inputs(), PRESENCE);
        assertTrue(second.artifacts().stream().allMatch(a -> a.outcome() == Outcome.CACHED), second.artifacts().toString());
        assertEquals(first.assets(), second.assets());
        for (int i = 0; i < first.assets().size(); i++) {
            assertEquals(first.assets().get(i).occurrences(), second.assets().get(i).occurrences());
        }
        final CryptoInventory third = cached.analyze(inputs(),
                AnalysisOptions.builder().rescan(true).reachability(false).build());
        assertTrue(third.artifacts().stream().allMatch(a -> a.outcome() == Outcome.ANALYZED), third.artifacts().toString());
        // other dependencies don't reuse them
        final CryptoInventory fourth = cached.analyze(
                input(InputArtifact.builder(LIB, lib).dependencies(List.of()).build(), InputArtifact.builder(APP, app).build()),
                PRESENCE);
        assertTrue(fourth.artifacts().stream().allMatch(a -> a.outcome() == Outcome.ANALYZED), fourth.artifacts().toString());
    }

    /** Results made with other limits aren't reused; those reused still say which limits were reached. */
    @Test
    void cachedResultsAreOfTheSameLimits(@TempDir Path cache) {
        final Cryptid cached = Cryptid.builder().cacheDirectory(cache).build();
        cached.analyze(inputs(), PRESENCE);
        final Limits limits = Limits.defaults().with(Limit.CONSTANTS_PER_VALUE, 64);
        final AnalysisOptions options = AnalysisOptions.builder().reachability(false).limits(limits).build();
        final CryptoInventory other = cached.analyze(inputs(), options);
        assertTrue(other.artifacts().stream().allMatch(a -> a.outcome() == Outcome.ANALYZED), other.artifacts().toString());
        assertEquals(limits, other.limits().orElseThrow());
        final CryptoInventory again = cached.analyze(inputs(), options);
        assertTrue(again.artifacts().stream().allMatch(a -> a.outcome() == Outcome.CACHED), again.artifacts().toString());
        assertEquals(limits, again.limits().orElseThrow());
    }

    @Test
    void occurrencesNameLimitsReached(@TempDir Path dir, @TempDir Path cache) throws Exception {
        final Path jar = TestJars.compile(dir, "choice", Map.of("org/acme/app/Choice.java", """
                package org.acme.app;
                import java.security.MessageDigest;
                public class Choice {
                    public void run(int i) throws Exception {
                        MessageDigest.getInstance(i == 0 ? "SHA-256" : i == 1 ? "SHA-384" : "SHA-512");
                    }
                }
                """), null);
        final Cryptid cached = Cryptid.builder().cacheDirectory(cache).build();
        final AnalysisInput input = input(InputArtifact.builder(APP, jar).dependencies(List.of()).build());
        final AnalysisOptions options = AnalysisOptions.builder().reachability(false)
                .limits(Limits.defaults().with(Limit.CONSTANTS_PER_VALUE, 2)).build();
        // the second time from the cache
        for (Outcome outcome : List.of(Outcome.ANALYZED, Outcome.CACHED)) {
            final CryptoInventory inventory = cached.analyze(input, options);
            assertEquals(outcome, inventory.artifacts().get(0).outcome());
            final AssetOccurrence o = occurrences(inventory).get(0);
            assertEquals(List.of("constants-per-value"), o.limits());
            assertEquals(List.of("limit constants-per-value"),
                    o.unresolved().stream().map(u -> u.replaceFirst(" \\S+:\\d+$", "")).toList());
        }
        assertEquals(List.of(), occurrences(cached.analyze(input, PRESENCE)).get(0).limits());
    }

    /** Reachability isn't kept with an artifact's result: it's computed again, also with no artifact of the application. */
    @Test
    void cachedResultsKeepReachability(@TempDir Path cache) {
        final Cryptid cached = Cryptid.builder().cacheDirectory(cache).build();
        final AnalysisInput input = AnalysisInput.builder()
                .artifacts(inputs().artifacts())
                .entryPoint(EntryPoint.builder(new MethodId("org.acme.app.App", "run", "()V"), EntryPoint.HTTP).build())
                .instantiatedClass("org.acme.app.App")
                .build();
        final CryptoInventory first = cached.analyze(input, AnalysisOptions.defaults());
        final CryptoInventory second = cached.analyze(input, AnalysisOptions.defaults());
        assertTrue(second.artifacts().stream().allMatch(a -> a.outcome() == Outcome.CACHED), second.artifacts().toString());
        // each of them, as occurrences are equal by location alone
        for (CryptoInventory inventory : List.of(first, second)) {
            final List<AssetOccurrence> occurrences = occurrences(inventory);
            assertEquals(1, occurrences.size(), occurrences.toString());
            final AssetOccurrence o = occurrences.get(0);
            assertEquals(AssetOccurrence.Reachability.REACHED, o.reachability());
            assertEquals(input.entryPoints(), o.reachedBy());
            assertEquals(List.of(new MethodId("org.acme.app.App", "run", "()V")), o.path());
        }
        assertEquals(first.entryPoints(), second.entryPoints());
    }

    /** Finding no entry point fails an analysis of cached results as it does a first one. */
    @Test
    void cachedResultsWithoutEntryPointsFail(@TempDir Path cache) {
        final Cryptid cached = Cryptid.builder().cacheDirectory(cache).build();
        cached.analyze(inputs(), PRESENCE);
        assertThrows(NoEntryPointsException.class, () -> cached.analyze(inputs(), AnalysisOptions.defaults()));
    }

    /** What can't run because classes are missing isn't kept with an artifact's result either. */
    @Test
    void cachedResultsKeepWhatIsUnavailable(@TempDir Path dir, @TempDir Path cache) throws Exception {
        final Path gone = TestJars.compile(dir, "gone", Map.of("org/acme/gone/Base.java", """
                package org.acme.gone;
                public class Base {
                }
                """), null);
        final Path user = TestJars.compile(dir, "user", Map.of("org/acme/user/User.java", """
                package org.acme.user;
                import java.security.MessageDigest;
                public class User extends org.acme.gone.Base {
                    public MessageDigest digest() throws Exception {
                        return MessageDigest.getInstance("SHA-256");
                    }
                }
                """), gone);
        final AnalysisInput input = input(
                InputArtifact.builder(ArtifactCoordinates.jar("org.acme", "user", "1.0"), user).build());
        final Cryptid cached = Cryptid.builder().cacheDirectory(cache).build();
        final CryptoInventory first = cached.analyze(input, PRESENCE);
        final CryptoInventory second = cached.analyze(input, PRESENCE);
        assertEquals(Outcome.CACHED, second.artifacts().get(0).outcome());
        assertEquals(List.of(List.of("org.acme.gone.Base")),
                occurrences(first).stream().map(AssetOccurrence::unavailable).toList());
        assertEquals(occurrences(first).stream().map(AssetOccurrence::unavailable).toList(),
                occurrences(second).stream().map(AssetOccurrence::unavailable).toList());
    }

    private static List<AssetOccurrence> occurrences(CryptoInventory inventory) {
        return inventory.assets().stream().flatMap(a -> a.occurrences().stream()).toList();
    }

    @Test
    void reportsAFailedArtifact(@TempDir Path dir) throws Exception {
        final Path broken = Files.writeString(dir.resolve("broken.jar"), "not a JAR");
        final ArtifactCoordinates coords = ArtifactCoordinates.jar("org.acme", "broken", "1.0");
        final CryptoInventory inventory = cryptid.analyze(
                input(InputArtifact.builder(coords, broken).build(), InputArtifact.builder(LIB, lib).build()),
                PRESENCE);
        final ArtifactAnalysis failed = inventory.artifacts().get(0);
        assertEquals(Outcome.FAILED, failed.outcome());
        assertNotNull(failed.failure());
        assertEquals(Outcome.ANALYZED, inventory.artifacts().get(1).outcome());
    }

    @Test
    void rejectsDuplicateCoordinates() {
        assertThrows(IllegalArgumentException.class, () -> cryptid.analyze(
                input(InputArtifact.builder(LIB, lib).build(), InputArtifact.builder(LIB, app).build()),
                AnalysisOptions.defaults()));
    }

    @Test
    void keepsSuppliedEntryPointsAndWalksFromThem() {
        final EntryPoint run = EntryPoint.builder(new MethodId("org.acme.app.App", "run", "()V"), EntryPoint.HTTP)
                .address("GET /run")
                .build();
        final CryptoInventory inventory = cryptid.analyze(AnalysisInput.builder()
                .artifacts(inputs().artifacts())
                .entryPoint(run)
                .instantiatedClass("org.acme.app.App")
                .build(),
                AnalysisOptions.defaults());
        assertEquals(List.of(run), inventory.entryPoints());
        assertEquals(EntryPoint.Source.SUPPLIED, run.source());
        assertEquals(EntryPoint.Exposure.EXTERNAL, run.exposure());
        assertTrue(run.authenticated().isEmpty());
        for (CryptoAsset a : inventory.assets()) {
            for (AssetOccurrence o : a.occurrences()) {
                assertTrue(o.reachability() != AssetOccurrence.Reachability.UNKNOWN, o.toString());
                if (o.reachability() == AssetOccurrence.Reachability.REACHED && !o.reachedBy().isEmpty()) {
                    assertEquals(List.of(run), o.reachedBy());
                    assertEquals(run.method(), o.path().get(0));
                }
            }
        }
    }

    @Test
    void withoutReachabilityItIsUnknown() {
        for (CryptoAsset a : cryptid.analyze(inputs(), PRESENCE).assets()) {
            for (AssetOccurrence o : a.occurrences()) {
                assertEquals(AssetOccurrence.Reachability.UNKNOWN, o.reachability());
                assertEquals(List.of(), o.reachedBy());
                assertEquals(List.of(), o.path());
            }
        }
    }

    /** Reachability asked for, by default, and no entry point found: the analysis fails, rather than report it unknown. */
    @Test
    void reachabilityWithoutEntryPointsFails() {
        final NoEntryPointsException e = assertThrows(NoEntryPointsException.class,
                () -> cryptid.analyze(inputs(), AnalysisOptions.defaults()));
        assertEquals(0, e.applicationArtifacts(), e.getMessage());
    }

    @Test
    void inputArtifactsDefaultToUnknownDependenciesOutsideTheApplication() {
        final InputArtifact a = InputArtifact.builder(LIB, lib).build();
        assertTrue(a.dependencies().isEmpty());
        assertFalse(a.application());
        assertEquals(List.of(), InputArtifact.builder(LIB, lib).dependencies(List.of()).build().dependencies().orElseThrow());
        assertTrue(InputArtifact.builder(APP, app).application(true).build().application());
    }

    /** What a job only the JDK runs is given isn't taken for a provider's class, which has to be registered. */
    @Test
    void reportsWhatAJobTheJdkRunsIsGiven(@TempDir Path dir) throws Exception {
        final Path jobs = TestJars.compile(dir, "jobs", Map.of("org/acme/jobs/Main.java", """
                package org.acme.jobs;
                import java.security.MessageDigest;
                public class Main {
                    public static void main(String[] args) { new Thread(new Job("SHA-256")).start(); }
                }
                class Job implements Runnable {
                    private final String alg;
                    Job(String alg) { this.alg = alg; }
                    public void run() {
                        try { MessageDigest.getInstance(alg); } catch (Exception e) { throw new RuntimeException(e); }
                    }
                }
                """), null);
        final CryptoInventory inventory = cryptid.analyze(AnalysisInput.builder()
                .artifacts(List.of(InputArtifact.builder(ArtifactCoordinates.jar("org.acme", "jobs", "1"), jobs)
                        .dependencies(List.of()).build()))
                .entryPoint(EntryPoint.builder(new MethodId("org.acme.jobs.Main", "main", "([Ljava/lang/String;)V"),
                        EntryPoint.MAIN).build())
                .build(), AnalysisOptions.defaults());
        assertEquals(List.of("SHA-256"), inventory.assets().stream().map(CryptoAsset::name).toList());
    }

    @Test
    void classifiesUsesAndProvisions(@TempDir Path dir) throws Exception {
        // a stand-in for Bouncy Castle: its engine, a factory composing it, and a JCA SPI
        final Path bc = TestJars.compile(dir, "bc", Map.of(
                "org/bouncycastle/crypto/engines/AESEngine.java",
                "package org.bouncycastle.crypto.engines; public class AESEngine {}",
                "org/bouncycastle/crypto/util/Factory.java",
                """
                        package org.bouncycastle.crypto.util;
                        public class Factory { public static Object aes() { return new org.bouncycastle.crypto.engines.AESEngine(); } }
                        """,
                "org/bouncycastle/jcajce/provider/Spi.java", """
                        package org.bouncycastle.jcajce.provider;
                        import java.security.*;
                        public abstract class Spi extends MessageDigestSpi {
                            Object digest() throws Exception { return MessageDigest.getInstance("SHA-256"); }
                        }
                        """), null);
        final Path user = TestJars.compile(dir, "user", Map.of("org/acme/user/User.java", """
                package org.acme.user;
                public class User { Object aes() { return new org.bouncycastle.crypto.engines.AESEngine(); } }
                """), bc);
        final ArtifactCoordinates bcCoords = ArtifactCoordinates.jar("org.bouncycastle", "bc", "1");
        final ArtifactCoordinates userCoords = ArtifactCoordinates.jar("org.acme", "user", "1");
        final CryptoInventory inventory = cryptid
                .analyze(input(InputArtifact.builder(bcCoords, bc).dependencies(List.of()).build(),
                        InputArtifact.builder(userCoords, user).dependencies(List.of(bcCoords)).build()), PRESENCE);
        final Map<String, AssetOccurrence.Role> roles = new TreeMap<>();
        inventory.assets().forEach(a -> a.occurrences().forEach(o -> roles.put(o.location().method().className(), o.role())));
        // a library composing its own primitive, and a JCA SPI implementation, provide
        assertEquals(AssetOccurrence.Role.PROVISION, roles.get("org.bouncycastle.crypto.util.Factory"), roles.toString());
        assertEquals(AssetOccurrence.Role.PROVISION, roles.get("org.bouncycastle.jcajce.provider.Spi"), roles.toString());
        // another artifact calling the library uses
        assertEquals(AssetOccurrence.Role.USE, roles.get("org.acme.user.User"), roles.toString());
    }
}
