package io.github.aloubyansky.cryptid.scan;

import static io.github.aloubyansky.cryptid.scan.BytecodeScannerTest.coords;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.AssetOccurrence;
import io.github.aloubyansky.cryptid.CryptoAsset;
import io.github.aloubyansky.cryptid.Limit;
import io.github.aloubyansky.cryptid.Limits;
import io.github.aloubyansky.cryptid.TestJars;
import io.github.aloubyansky.cryptid.program.JarCache;

/**
 * Each limit of the analysis, reached by a short example: the occurrences it makes less precise say so,
 * and a higher value makes them precise. And ordinary code the defaults are to do for.
 */
class LimitsTest {

    private static final String NAMED = """
            interface Named { String alg(); }
            static class Sha implements Named { public String alg() { return "SHA-256"; } }
            static class Md implements Named { public String alg() { return "MD5"; } }
            static class Sha3 implements Named { public String alg() { return "SHA3-256"; } }
            static void label() { System.out.println(new Md().alg() + new Sha3().alg()); }
            """;

    @TempDir
    Path tmp;

    @Test
    void constantsPerValue() throws Exception {
        final String code = """
                static void digest(int i) throws Exception {
                    MessageDigest.getInstance(i == 0 ? "SHA-256" : i == 1 ? "SHA-384" : "SHA-512");
                }
                """;
        assertAssets(List.of("SHA-256 in digest", "SHA-384 in digest", "SHA-512 in digest"), Limits.defaults(), code);
        assertAssets(List.of("unknown in digest, constants-per-value"), with(Limit.CONSTANTS_PER_VALUE, 2), code);
    }

    @Test
    void inputsPerMethod() throws Exception {
        final String code = NAMED + """
                static void digest(Named n) throws Exception {
                    MessageDigest.getInstance(System.nanoTime() > 0 ? n.alg() : "SHA-512");
                }
                static void sha() throws Exception { digest(new Sha()); }
                static void md() throws Exception { digest(new Md()); }
                """;
        assertAssets(List.of("MD5 in digest", "SHA-256 in digest", "SHA-512 in digest"), Limits.defaults(), code);
        // their classes are taken together, which gives the same here, but it isn't known to
        assertAssets(List.of("MD5 in digest, inputs-per-method", "SHA-256 in digest, inputs-per-method",
                "SHA-512 in digest, inputs-per-method"), with(Limit.INPUTS_PER_METHOD, 1), code);
    }

    /** The limit is each method's on the way, or those given to several parameters multiply with each call in between. */
    @Test
    void inputsPerMethodInBetween() throws Exception {
        final String code = NAMED + """
                static void digest(Named n) throws Exception {
                    MessageDigest.getInstance(System.nanoTime() > 0 ? n.alg() : "SHA-512");
                }
                static void either(Named a, Named b) throws Exception { digest(a); digest(b); }
                static void sha() throws Exception { either(new Sha(), new Sha()); either(new Md(), new Sha()); }
                static void md() throws Exception { either(new Md(), new Md()); either(new Sha(), new Md()); }
                """;
        // digest is given no more than two, and either, which is asked about one of its parameters at a time, too
        assertAssets(List.of("MD5 in digest", "SHA-256 in digest", "SHA-512 in digest"), with(Limit.INPUTS_PER_METHOD, 2),
                code);
        assertAssets(List.of("MD5 in digest, inputs-per-method", "SHA-256 in digest, inputs-per-method",
                "SHA-512 in digest, inputs-per-method"), with(Limit.INPUTS_PER_METHOD, 1), code);
    }

    /** Objects taken together are still told apart by the constants given with them. */
    @Test
    void inputsPerMethodWithConstants() throws Exception {
        final String code = NAMED + """
                static void of(Named n, String kind) throws Exception {
                    MessageDigest.getInstance(kind.equals("own") ? n.alg() : "SHA-1");
                }
                static void sha() throws Exception { of(new Sha(), "own"); }
                static void md() throws Exception { of(new Md(), "default"); }
                """;
        assertAssets(List.of("SHA-1 in md", "SHA-256 in sha"), Limits.defaults(), code);
        // the same, but it isn't known to be
        assertAssets(List.of("SHA-1 in md, inputs-per-method", "SHA-256 in sha, inputs-per-method"),
                with(Limit.INPUTS_PER_METHOD, 1), code);
    }

    @Test
    void alternativesPerObject() throws Exception {
        final String code = """
                static void key(int i) throws Exception {
                    KeyGenerator g = KeyGenerator.getInstance("AES");
                    g.init(i == 0 ? 128 : i == 1 ? 192 : 256);
                    g.generateKey();
                }
                """;
        final List<String> all = assets(Limits.defaults(), code);
        assertTrue(all.stream().noneMatch(a -> a.contains(",")), all.toString());
        final List<String> limited = assets(with(Limit.ALTERNATIVES_PER_OBJECT, 2), code);
        assertTrue(limited.size() < all.size(), limited.toString());
        assertTrue(limited.stream().allMatch(a -> a.endsWith(", alternatives-per-object")), limited.toString());
    }

    @Test
    void constantsPerValueACallerPasses() throws Exception {
        // said where they're chosen, and nothing of the other caller's is lost
        assertAssets(List.of("MD5 in one", "unknown in many, constants-per-value"), with(Limit.CONSTANTS_PER_VALUE, 2), """
                static void digest(String alg) throws Exception { MessageDigest.getInstance(alg); }
                static void many(int i) throws Exception {
                    digest(i == 0 ? "SHA-256" : i == 1 ? "SHA-384" : "SHA-512");
                }
                static void one() throws Exception { digest("MD5"); }
                """);
    }

    /** What a caller passes for a parameter that doesn't decide the name isn't asked about, so it takes up no limit. */
    @Test
    void inputsOfParametersDecidingTheName() throws Exception {
        final String code = """
                static void digest(String alg, String label, int level) throws Exception {
                    System.out.println(label + level);
                    MessageDigest.getInstance(alg);
                }
                static void label(int i) throws Exception { digest("SHA-256", i == 0 ? "a" : "b", i == 1 ? 2 : 3); }
                """;
        assertAssets(List.of("SHA-256 in label"), with(Limit.INPUTS_PER_CALLER, 1), code);
        final List<String> deciding = assets(with(Limit.INPUTS_PER_CALLER, 1), code.replace("getInstance(alg)",
                "getInstance(level == 2 ? alg : \"MD5\")"));
        assertTrue(deciding.stream().anyMatch(a -> a.endsWith(", inputs-per-caller")), deciding.toString());
    }

    @Test
    void combinationsPerCall() throws Exception {
        final String code = """
                static String name(String family, String size) { return family + size; }
                static void digest(String family, boolean b) throws Exception {
                    MessageDigest.getInstance(name(family, b ? "-256" : "-512"));
                }
                static void make(boolean b) throws Exception { digest("SHA", b); }
                """;
        assertAssets(List.of("SHA-256 in make", "SHA-512 in make"), Limits.defaults(), code);
        final List<String> limited = assets(with(Limit.COMBINATIONS_PER_CALL, 1), code);
        assertTrue(!limited.isEmpty() && limited.stream().allMatch(a -> a.endsWith(", combinations-per-call")),
                limited.toString());
    }

    @Test
    void inputsPerCaller() throws Exception {
        final String code = """
                static void digest(String family, String size) throws Exception { MessageDigest.getInstance(family + size); }
                static void sized(String family) throws Exception { digest(family, "-256"); digest(family, "-512"); }
                static void make() throws Exception { sized("SHA"); }
                """;
        assertAssets(List.of("SHA-256 in make", "SHA-512 in make"), Limits.defaults(), code);
        final List<String> limited = assets(with(Limit.INPUTS_PER_CALLER, 1), code);
        assertTrue(!limited.isEmpty() && limited.stream().allMatch(a -> a.contains("inputs-per-caller")), limited.toString());
    }

    @Test
    void sourcesPerValue() throws Exception {
        final String code = """
                static abstract class Base { String alg; }
                static class A extends Base { A(String a) { alg = a; } }
                static class B extends Base { B(String b) { alg = b; } }
                static void digest(Base b) throws Exception { MessageDigest.getInstance(b.alg); }
                static void make(Base any) throws Exception { digest(any); new A("SHA-256"); new B("SHA-512"); }
                """;
        final List<String> all = assets(Limits.defaults(), code);
        assertTrue(all.size() >= 2 && all.stream().noneMatch(a -> a.contains(",")), all.toString());
        final List<String> limited = assets(with(Limit.SOURCES_PER_VALUE, 1), code);
        assertTrue(limited.stream().anyMatch(a -> a.contains("sources-per-value")), limited.toString());
    }

    @Test
    void callsDown() throws Exception {
        final String code = NAMED + """
                static String g1(Named n) { return n.alg(); }
                static String g2(Named n) { return g1(n); }
                static String g3(Named n) { return g2(n); }
                static void digest(Named n) throws Exception { MessageDigest.getInstance(g3(n)); }
                static void make() throws Exception { digest(new Sha()); }
                """;
        assertAssets(List.of("SHA-256 in digest"), Limits.defaults(), code);
        final List<String> limited = assets(with(Limit.CALLS_DOWN, 1), code);
        assertTrue(!limited.isEmpty() && limited.stream().allMatch(a -> a.endsWith(", calls-down")), limited.toString());
    }

    @Test
    void placesPerObject() throws Exception {
        final String code = """
                static void encrypt(Key k) throws Exception {
                    Cipher c = Cipher.getInstance("AES/CBC/NoPadding");
                    init(c, k);
                }
                static void init(Cipher c, Key k) throws Exception { c.init(Cipher.ENCRYPT_MODE, k); }
                """;
        assertAssets(List.of("AES-CBC in encrypt"), Limits.defaults(), code);
        assertAssets(List.of("AES-CBC in encrypt, places-per-object"), with(Limit.PLACES_PER_OBJECT, 1), code);
    }

    /** A helper creating a cipher for many callers: each is a place it's followed to, and beyond the limit it says so. */
    @Test
    void aHelperCreatingAnObjectForManyCallers() throws Exception {
        assertAssets(List.of("AES-CBC in create"), Limits.defaults(), createdFor(300));
        assertAssets(List.of("AES-CBC in create, places-per-object"), Limits.defaults(), createdFor(600));
        assertAssets(List.of("AES-CBC in create"), with(Limit.PLACES_PER_OBJECT, 1000), createdFor(600));
    }

    private static String createdFor(int callers) {
        return """
                static Cipher create() throws Exception { return Cipher.getInstance("AES/CBC/NoPadding"); }
                """ + IntStream.range(0, callers).mapToObj(i -> """
                static void c%d(Key k) throws Exception { create().init(Cipher.ENCRYPT_MODE, k); }
                """.formatted(i)).collect(Collectors.joining());
    }

    /** A helper of many callers, as any program has: no limit is on those. */
    @Test
    void aHelperOfManyCallers() throws Exception {
        final String callers = IntStream.range(0, 100).mapToObj(i -> """
                static void c%d() throws Exception { digest("SHA-%s"); }
                """.formatted(i, i % 2 == 0 ? "256" : "512")).collect(Collectors.joining());
        final List<String> assets = assets(Limits.defaults(), """
                static void digest(String alg) throws Exception { MessageDigest.getInstance(alg); }
                """ + callers);
        assertEquals(100, assets.size(), assets.toString());
        assertTrue(assets.stream().noneMatch(a -> a.contains(",")), assets.toString());
    }

    /** More names than {@link Limit#INPUTS_PER_CALLER}, each put together from what another caller gives. */
    @Test
    void aHelperOfMoreCallersThanInputsOfOne() throws Exception {
        final String callers = IntStream.range(0, 300).mapToObj(i -> """
                static void c%1$d() throws Exception { sized("%1$d"); }
                """.formatted(i)).collect(Collectors.joining());
        final List<String> assets = assets(Limits.defaults(), """
                static void digest(String family, String size) throws Exception { MessageDigest.getInstance(family + size); }
                static void sized(String size) throws Exception { digest("SHA-", size); }
                static void last() throws Exception { sized("512"); }
                """ + callers);
        assertTrue(assets.containsAll(List.of("SHA-256 in c256", "SHA-512 in last")), assets.toString());
        assertTrue(assets.stream().noneMatch(a -> a.contains(",")), assets.toString());
    }

    private static Limits with(Limit limit, int value) {
        return Limits.defaults().with(limit, value);
    }

    private void assertAssets(List<String> expected, Limits limits, String members) throws IOException {
        assertEquals(expected, assets(limits, members));
    }

    /** The assets found, each as {@code <name> in <method>} with the limits that made it less precise. */
    private List<String> assets(Limits limits, String members) throws IOException {
        final Path app = TestJars.compile(tmp, "app", Map.of("org/app/App.java", """
                package org.app;
                import java.security.*;
                import javax.crypto.*;
                public class App {
                %s
                }
                """.formatted(members)), null);
        final ArtifactCoordinates artifact = coords("org.app/app/1.0");
        final List<String> result = new ArrayList<>();
        try (JarCache jars = new JarCache()) {
            for (CryptoAsset a : Scans.read(jars, Map.of(artifact, app), (x, m) -> true, limits).scan(artifact).assets()) {
                for (AssetOccurrence o : a.occurrences()) {
                    result.add(a.name() + " in " + o.location().method().name()
                            + (o.limits().isEmpty() ? "" : ", " + String.join(", ", o.limits())));
                }
            }
        }
        result.sort(null);
        return result;
    }
}
