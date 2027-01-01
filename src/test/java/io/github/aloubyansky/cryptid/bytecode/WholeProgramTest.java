package io.github.aloubyansky.cryptid.bytecode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.InputArtifact;
import io.github.aloubyansky.cryptid.Limits;
import io.github.aloubyansky.cryptid.TestJars;
import io.github.aloubyansky.cryptid.program.JarCache;
import io.github.aloubyansky.cryptid.program.JarModels;
import io.github.aloubyansky.cryptid.program.Program;
import io.github.aloubyansky.cryptid.program.Programs;

/**
 * A program is analyzed as the JVM runs it: which JAR a class is in makes no difference to what its
 * methods give, and neither does which method is interpreted first.
 */
class WholeProgramTest {

    private static final String STRING = "()Ljava/lang/String;";

    private static final Map<String, String> LIB = Map.of(
            "lib/Digest.java", "package lib; public interface Digest { String alg(); }",
            "lib/Base.java", """
                    package lib;
                    public class Base {
                        public final Base fluent() { return this; }
                        public String name() { return "NONE"; }
                    }
                    """,
            "lib/Sha.java", "package lib; public class Sha implements Digest { public String alg() { return \"SHA-256\"; } }",
            "lib/Md.java", "package lib; class Md implements Digest { public String alg() { return \"MD5\"; } }",
            "lib/F.java", """
                    package lib;
                    public final class F {
                        public static final String ALG = compute();
                        public static String configured = System.getenv("ALG");
                        public static Digest cached;
                        private static String compute() { return "AES"; }
                        static Digest id(Digest d) { return d; }
                        public static Digest make() { return new Sha(); }
                        public static Digest wrapped() { return id(new Md()); }
                        public static Digest partlyKnown() { return cached != null ? cached : new Sha(); }
                        public static String env() {
                            return System.getenv("ALG");
                        }
                    }
                    """,
            "lib/Alg.java", """
                    package lib;
                    public class Alg {
                        public final String name;
                        final String parent;
                        public Alg(String name) { this(name, "none"); }
                        Alg(String name, String parent) { this.name = name; this.parent = parent; }
                    }
                    """,
            "lib/Table.java", """
                    package lib;
                    import java.util.HashMap;
                    import java.util.Map;
                    public class Table {
                        private static final Map<String, Alg> TABLE = new HashMap<>();
                        public static void register(String uri, Alg alg) { TABLE.put(uri, alg); }
                        static { register("sha", new Alg("SHA-256")); register("md", new Alg("MD5")); }
                        public static Alg get(String uri) { return TABLE.get(uri); }
                        public static String nameOf(String uri) { return get(uri).name; }
                    }
                    """);

    private static final Map<String, String> APP = Map.of(
            "app/Sub.java", """
                    package app;
                    class Sub extends lib.Base {
                        @Override public String name() { return "AES"; }
                    }
                    """,
            "app/App.java", """
                    package app;
                    import lib.*;
                    final class App {
                        static final Alg OTHER = new Alg("HmacSHA1");
                        static String later;
                        static void sink(String s) {}
                        static String constant() { sink(F.ALG); return F.ALG; }
                        static String prefixed() { return "x" + F.ALG; }
                        static String direct() { Digest d = new Sha(); return d.alg(); }
                        static String factory() { return F.make().alg(); }
                        static String fluent() { Base s = new Sub(); return s.fluent().name(); }
                        static String partly() { return F.partlyKnown().alg(); }
                        static String either(boolean b) { Digest d = b ? new Sha() : F.wrapped(); return d.alg(); }
                        static String lost() { return F.env(); }
                        static String lostInField() { return F.configured; }
                        static String looked() { return Table.nameOf("sha"); }
                        static String other() { return OTHER.name; }
                        static String even(int n) { return n == 0 ? constant() : odd(n - 1); }
                        static String odd(int n) { return n == 0 ? later : even(n - 1); }
                        static String writer() { String r = odd(1); later = "DES"; return r; }
                    }
                    """);

    private static final List<String> METHODS = List.of("constant" + STRING, "prefixed" + STRING, "direct" + STRING,
            "factory" + STRING, "fluent" + STRING, "partly" + STRING, "either(Z)Ljava/lang/String;", "lost" + STRING,
            "lostInField" + STRING, "looked" + STRING, "other" + STRING, "even(I)Ljava/lang/String;",
            "odd(I)Ljava/lang/String;", "writer" + STRING);

    /** The program, its library in a JAR of its own or not. */
    private static Program program(JarCache jars, Path dir, boolean apart) throws Exception {
        final ArtifactCoordinates app = ArtifactCoordinates.jar("g", "app", "1");
        final List<InputArtifact> inputs;
        if (apart) {
            final Path lib = TestJars.compile(dir, "lib", LIB, null);
            inputs = List.of(InputArtifact.builder(app, TestJars.compile(dir, "app", APP, lib)).build(),
                    InputArtifact.builder(ArtifactCoordinates.jar("g", "lib", "1"), lib).build());
        } else {
            final Map<String, String> all = new TreeMap<>(LIB);
            all.putAll(APP);
            inputs = List.of(InputArtifact.builder(app, TestJars.compile(dir, "all", all, null)).build());
        }
        return Programs.read(jars, inputs);
    }

    private static String known(AVal value) {
        return value == null ? "nothing" : new ArrayList<>(value.consts()) + " " + value.completeness() + " " + value.causes();
    }

    /** What each method returns, asked for together in an order. */
    private static Map<String, String> returned(JarModels models, List<String> order) {
        final Analyzer analyzer = new Analyzer(models);
        analyzer.ask(order.stream().map(m -> "app/App." + m).toList());
        analyzer.runQueued();
        final Map<String, String> result = new TreeMap<>();
        for (String m : METHODS) {
            result.put(m, known(analyzer.returned("app/App." + m)));
        }
        return result;
    }

    private static String value(Map<String, String> returned, String method) {
        return returned.entrySet().stream().filter(e -> e.getKey().startsWith(method + "(")).findFirst().orElseThrow()
                .getValue();
    }

    @Test
    void aClassInAnotherJarIsAsOneInTheSame(@TempDir Path together, @TempDir Path apart) throws Exception {
        try (JarCache jars = new JarCache();
                Program one = program(jars, together, false);
                Program two = program(jars, apart, true)) {
            final Map<String, String> returned = returned(one.models(), METHODS);
            assertEquals(returned, returned(two.models(), METHODS));
            assertEquals("[AES] EXACT []", value(returned, "constant"));
            assertEquals("[xAES] EXACT []", value(returned, "prefixed"));
            assertEquals("[SHA-256] EXACT []", value(returned, "direct"));
            assertEquals("[SHA-256] EXACT []", value(returned, "factory"));
            assertEquals("[AES] EXACT []", value(returned, "fluent"));
            // a field nothing is known about may hold another one
            assertTrue(value(returned, "partly").contains("OPEN") || value(returned, "partly").contains("MD5"),
                    value(returned, "partly"));
            assertEquals("[MD5, SHA-256] EXACT []", value(returned, "either"));
            // what's lost is said to be where it's lost, whatever JAR that is
            assertTrue(value(returned, "lost").contains("lib/F.env"), value(returned, "lost"));
            assertTrue(value(returned, "lostInField").contains("lib/F.<clinit>"), value(returned, "lostInField"));
        }
    }

    /** Methods calling each other, reading fields and a table that others fill, asked for in many orders. */
    @Test
    void whichIsInterpretedFirstMakesNoDifference(@TempDir Path dir) throws Exception {
        try (JarCache jars = new JarCache(); Program program = program(jars, dir, true)) {
            final Map<String, String> expected = returned(program.models(), METHODS);
            final List<String> order = new ArrayList<>(METHODS);
            Collections.reverse(order);
            assertEquals(expected, returned(program.models(), order), "reversed");
            final Random random = new Random(7);
            for (int i = 0; i < 50; i++) {
                Collections.shuffle(order, random);
                assertEquals(expected, returned(program.models(), order), order::toString);
            }
        }
    }

    /** Values passed to a parameter, and the objects given, are found through an index of either program. */
    @Test
    void callersAreFoundInAnyJar(@TempDir Path together, @TempDir Path apart) throws Exception {
        for (boolean separate : new boolean[] { false, true }) {
            try (JarCache jars = new JarCache(); Program program = program(jars, separate ? apart : together, separate)) {
                final DemandCallIndex index = new DemandCallIndex(program, c -> false, (a, m) -> true,
                        new LimitMeter(Limits.defaults()));
                final List<Hit> hits = Asked.of(index, () -> index.resolve("app/App.sink(Ljava/lang/String;)V", 1L));
                assertEquals(1, hits.size());
                assertEquals("AES", hits.get(0).value());
                final Set<String> names = new TreeSet<>();
                Asked.of(index, () -> index.resolve("lib/Alg.<init>(Ljava/lang/String;)V", 1L))
                        .forEach(h -> names.add((String) h.value()));
                assertEquals(Set.of("HmacSHA1", "MD5", "SHA-256"), names);
            }
        }
    }
}
