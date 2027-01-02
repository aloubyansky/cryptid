package io.github.aloubyansky.cryptid.scan;

import static io.github.aloubyansky.cryptid.scan.BytecodeScannerTest.bom;
import static io.github.aloubyansky.cryptid.scan.BytecodeScannerTest.coords;
import static io.github.aloubyansky.cryptid.scan.BytecodeScannerTest.names;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import org.cyclonedx.model.Bom;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.TestJars;
import io.github.aloubyansky.cryptid.program.JarCache;

/**
 * An object is the same whatever JAR creates it: a table of algorithms gives the same values to a
 * caller in its own JAR and to one in another.
 */
class PackagingTest {

    private static final Map<String, String> TABLE = Map.of("org/lib/Algorithm.java", """
            package org.lib;
            public class Algorithm {
                public final String jceName;
                public Algorithm(String jceName) { this.jceName = jceName; }
            }
            """, "org/lib/Registry.java", """
            package org.lib;
            import java.util.HashMap;
            import java.util.Map;
            public class Registry {
                private static final Map<String, Algorithm> ALGORITHMS = new HashMap<>();
                private static final Algorithm FIXED = new Algorithm("SHA-384");
                static {
                    ALGORITHMS.put("urn:sha256", new Algorithm("SHA-256"));
                    ALGORITHMS.put("urn:sha512", new Algorithm("SHA-512"));
                    ALGORITHMS.put("urn:md5", new Algorithm("MD5"));
                }
                public static String translate(String uri) { return ALGORITHMS.get(uri).jceName; }
                public static String fixed() { return FIXED.jceName; }
            }
            """);

    @TempDir
    Path tmp;

    @Test
    void lookupByAConstantKey() throws Exception {
        assertDigests(List.of("SHA-256 @ org.lib/Registry.java:8"), "Registry.translate(\"urn:sha256\")");
    }

    @Test
    void fieldOfAFixedObject() throws Exception {
        assertDigests(List.of("SHA-384 @ org.lib/Registry.java:6"), "Registry.fixed()");
    }

    /** It returns one of the table's rows, whichever: all are given, each where it's made (D17). */
    @Test
    void lookupByAKeyKnownAtRunTimeOnly() throws Exception {
        assertDigests(List.of("MD5 @ org.lib/Registry.java:10", "SHA-256 @ org.lib/Registry.java:8",
                "SHA-512 @ org.lib/Registry.java:9"), "Registry.translate(System.getProperty(\"uri\"))");
    }

    /**
     * A name chosen by the called method's parameter isn't chosen by the calling method's of the
     * same index: here a mode, whose callers have no say in the digest.
     */
    @Test
    void nameChosenByAParameterOfTheCalledMethod() throws Exception {
        final Map<String, String> names = Map.of("org/lib/Names.java", """
                package org.lib;
                public class Names {
                    public static String of(String kind) {
                        switch (kind) {
                            case "short": return "SHA-256";
                            default: return "SHA-512";
                        }
                    }
                }
                """);
        final Map<String, String> user = Map.of("org/app/User.java", """
                package org.app;
                import java.security.MessageDigest;
                import org.lib.Names;
                public class User {
                    private final String kind = System.getProperty("kind");
                    private MessageDigest digest(int mode) throws Exception {
                        return MessageDigest.getInstance(Names.of(kind));
                    }
                    public MessageDigest digest() throws Exception {
                        return digest(1);
                    }
                }
                """);
        assertDigests(List.of("SHA-256 @ org.app/User.java:7", "SHA-512 @ org.app/User.java:7"), names, user);
    }

    /** WSS4J's {@code AlgorithmSuite}: a copy of the row looked up, kept in a field set by a setter. */
    @Test
    void rowKeptInAField() throws Exception {
        assertDigests(List.of("SHA-256 @ org.lib/Suite.java:7", "SHA-512 @ org.lib/Suite.java:8"),
                suite("type = TYPES.get(name);", "final"), SUITE_USER);
        assertDigests(List.of("SHA-256 @ org.lib/Suite.java:7", "SHA-512 @ org.lib/Suite.java:8"),
                suite("setType(new Type(TYPES.get(name)));", "final"), SUITE_USER);
    }

    /** The library has an implementation of its own, which isn't what the application passes. */
    @Test
    void implementationsOfTheApplicationPassedToTheLibrary() throws Exception {
        assertPassedToTheLibrary(List.of("SHA-256 @ org.lib/Digests.java:7"),
                "static void digest() throws Exception { Digests.of(new Sha()); }");
        assertPassedToTheLibrary(List.of("SHA-256 @ org.lib/Digests.java:7"),
                "static void digest() throws Exception { Digests.of(() -> \"SHA-256\"); }");
    }

    /** An object read from a list may be of any class of the program implementing the interface, in any JAR. */
    @Test
    void implementationTheLibraryDoesNotKnow() throws Exception {
        assertPassedToTheLibrary(List.of("MD5 @ org.lib/Digests.java:7", "SHA-256 @ org.lib/Digests.java:7"),
                "static void digest(java.util.List<Named> l) throws Exception { l.add(new Sha()); Digests.of(l.get(0)); }");
    }

    private void assertPassedToTheLibrary(List<String> expected, String use) throws Exception {
        final Map<String, String> library = Map.of("org/lib/Digests.java", """
                package org.lib;
                import java.security.MessageDigest;
                public class Digests {
                    static class Md implements Named { public String alg() { return "MD5"; } }
                    public static Named md() { return new Md(); }
                    public static MessageDigest of(Named n) throws Exception {
                        return MessageDigest.getInstance(n.alg());
                    }
                }
                """, "org/lib/Named.java", """
                package org.lib;
                public interface Named { String alg(); }
                """);
        final Map<String, String> user = Map.of("org/app/User.java", """
                package org.app;
                import org.lib.*;
                public class User {
                    static class Sha implements Named { public String alg() { return "SHA-256"; } }
                    static Named sha() { return new Sha(); }
                    %s
                }
                """.formatted(use));
        final Path lib = TestJars.compile(tmp, "lib", library, null);
        final ArtifactCoordinates scanned = coords("org.lib/lib/1.0");
        try (JarCache cache = new JarCache()) {
            final Bom bom = bom(Scans.read(cache,
                    Map.of(coords("org.app/app/1.0"), TestJars.compile(tmp, "app", user, lib), scanned, lib)).scan(scanned));
            final boolean open = bom.getComponents().stream().filter(c -> c.getProperties() != null)
                    .flatMap(c -> c.getProperties().stream()).anyMatch(p -> p.getName().equals("cryptid:open-values"));
            assertEquals(expected, names(bom).stream()
                    .map(n -> n.replaceAll("@ .*/org/lib/", "@ org.lib/") + (open ? ", open" : "")).toList());
        }
    }

    /** The library calls a getter on what it's given: which one runs is the application's to know. */
    @Test
    void getterOfAnObjectPassedToTheLibrary() throws Exception {
        final Map<String, String> library = Map.of("org/lib/Digests.java", """
                package org.lib;
                import java.security.MessageDigest;
                public class Digests {
                    public static MessageDigest of(Named n) throws Exception {
                        return MessageDigest.getInstance(n.alg());
                    }
                }
                """, "org/lib/Named.java", """
                package org.lib;
                public abstract class Named {
                    public abstract String alg();
                }
                """);
        final Map<String, String> user = Map.of("org/app/User.java", """
                package org.app;
                import org.lib.Digests;
                import org.lib.Named;
                public class User {
                    static class Sha extends Named {
                        public String alg() { return "SHA-256"; }
                    }
                    static class Unused extends Named {
                        public String alg() { return "MD5"; }
                    }
                    static Named unused() { return new Unused(); }
                    static void digest() throws Exception { Digests.of(new Sha()); }
                }
                """);
        final Path lib = TestJars.compile(tmp, "lib", library, null);
        final ArtifactCoordinates scanned = coords("org.lib/lib/1.0");
        assertEquals(List.of("SHA-256 @ org.lib/Digests.java:5"), digests(scanned,
                Map.of(coords("org.app/app/1.0"), TestJars.compile(tmp, "app", user, lib), scanned, lib)));
    }

    /** Called through a subclass of the user's own, set with the inherited setter or as {@code super.name()}. */
    @Test
    void methodsInheritedFromTheLibrary() throws Exception {
        final Map<String, String> base = Map.of("org/lib/Base.java", """
                package org.lib;
                public class Base {
                    private String set;
                    public static String fixed() { return "SHA-256"; }
                    public String name() { return "SHA-384"; }
                    public void set(String name) { this.set = name; }
                    public final String get() { return set; }
                }
                """);
        final Map<String, String> user = Map.of("org/app/User.java", """
                package org.app;
                import java.security.MessageDigest;
                import org.lib.Base;
                public class User extends Base {
                    public String name() { return super.name(); }
                    static void fixed(User u) throws Exception { MessageDigest.getInstance(User.fixed()); }
                    static void superclass() throws Exception { MessageDigest.getInstance(new User().name()); }
                    static void set() throws Exception {
                        User u = new User();
                        u.set("SHA-512");
                        MessageDigest.getInstance(u.get());
                    }
                    static void label() {
                        User u = new User();
                        u.set("MD5");
                        System.out.println(u.get());
                    }
                }
                """);
        assertDigests(List.of("SHA-256 @ org.app/User.java:6", "SHA-384 @ org.app/User.java:7",
                "SHA-512 @ org.app/User.java:10"), base, user);
    }

    /** What the library's setters store into the user's object, and what the user stores itself. */
    @Test
    void fieldOfTheLibrarysObject() throws Exception {
        final Map<String, String> conf = Map.of("org/lib/Conf.java", """
                package org.lib;
                public class Conf {
                    public String alg;
                    public void strong() { alg = "SHA-256"; }
                    public void weak() { alg = "MD5"; }
                    public final String alg() { return alg; }
                }
                """);
        final Map<String, String> user = Map.of("org/app/User.java", """
                package org.app;
                import java.security.MessageDigest;
                import org.lib.Conf;
                public class User {
                    static void setter() throws Exception {
                        Conf c = new Conf();
                        c.strong();
                        MessageDigest.getInstance(c.alg);
                    }
                    static void itself() throws Exception {
                        Conf c = new Conf();
                        c.alg = "SHA-512";
                        MessageDigest.getInstance(c.alg);
                    }
                    static void getter() throws Exception {
                        Conf c = new Conf();
                        c.strong();
                        MessageDigest.getInstance(c.alg());
                    }
                    static void label() {
                        Conf c = new Conf();
                        c.weak();
                    }
                }
                """);
        assertDigests(List.of("SHA-256 @ org.app/User.java:18", "SHA-256 @ org.app/User.java:8",
                "SHA-512 @ org.app/User.java:13"), conf, user);
    }

    /** An object the application gives a library's method, or calls it on: its own name, not another's. */
    @Test
    void objectGivenToTheLibrary() throws Exception {
        final Map<String, String> digests = Map.of(
                "c.digest();", "public void digest() throws Exception { MessageDigest.getInstance(alg); }",
                "Conf.digest(c);",
                "public static void digest(Conf c) throws Exception { MessageDigest.getInstance(c.alg()); }");
        for (Map.Entry<String, String> e : digests.entrySet()) {
            assertDigests("org.lib/lib/1.0", List.of("SHA-256 @ org.lib/Conf.java:8"), Map.of("org/lib/Conf.java", """
                    package org.lib;
                    import java.security.MessageDigest;
                    public class Conf {
                        private String alg;
                        public void strong() { alg = "SHA-256"; }
                        public void weak() { alg = "MD5"; }
                        public String alg() { return alg; }
                        %s
                    }
                    """.formatted(e.getValue())), Map.of("org/app/User.java", """
                    package org.app;
                    import org.lib.Conf;
                    public class User {
                        static void use() throws Exception {
                            Conf c = new Conf();
                            c.strong();
                            %s
                        }
                        static void label() {
                            Conf c = new Conf();
                            c.weak();
                            System.out.println(c.alg());
                        }
                    }
                    """.formatted(e.getKey())));
        }
    }

    @Test
    @Disabled("P16 in docs/roadmap.md: an object from a getter that could be overridden")
    void rowFromAGetterThatCouldBeOverridden() throws Exception {
        assertDigests(List.of("SHA-256 @ org.lib/Suite.java:7", "SHA-512 @ org.lib/Suite.java:8"),
                suite("type = TYPES.get(name);", ""), SUITE_USER);
    }

    private static Map<String, String> suite(String set, String getter) {
        return Map.of("org/lib/Suite.java", """
                package org.lib;
                import java.util.HashMap;
                import java.util.Map;
                public class Suite {
                    private static final Map<String, Type> TYPES = new HashMap<>();
                    static {
                        TYPES.put("a", new Type("SHA-256"));
                        TYPES.put("b", new Type("SHA-512"));
                    }
                    private Type type;
                    public Suite(String name) { %s }
                    public %s Type getType() { return type; }
                    void setType(Type t) { this.type = t; }
                    public static final class Type {
                        private final String digest;
                        public Type(String digest) { this.digest = digest; }
                        public Type(Type other) { this.digest = other.digest; }
                        public String getDigest() { return digest; }
                    }
                }
                """.formatted(set, getter));
    }

    private static final Map<String, String> SUITE_USER = Map.of("org/app/User.java", """
            package org.app;
            import java.security.MessageDigest;
            import org.lib.Suite;
            public class User {
                private final Suite suite;
                public User(Suite suite) { this.suite = suite; }
                public MessageDigest digest() throws Exception {
                    return MessageDigest.getInstance(suite.getType().getDigest());
                }
            }
            """);

    private static final Map<String, String> PAIR = Map.of("org/lib/Pair.java", """
            package org.lib;
            public final class Pair<A, B> {
                private A a;
                private B b;
                public Pair(A a, B b) { this.a = a; this.b = b; }
                public A getA() { return a; }
                public B getB() { return b; }
                public void setB(B b) { this.b = b; }
                public static Pair<String, String> of(String a, String b) { return new Pair<>(a, b); }
            }
            """);

    /** A value read from an object is what's put into that one, not into others of its class. */
    @Test
    void setterCalledOnOtherObjects() throws Exception {
        assertDigests(List.of("SHA-384 @ org.app/User.java:9"), PAIR, pairUser("""
                static MessageDigest use() throws Exception {
                    return MessageDigest.getInstance(new Pair<>("x", "SHA-384").getB()); }"""));
    }

    @Test
    void setterCalledOnAReturnedObject() throws Exception {
        assertPairDigest("""
                static MessageDigest use() throws Exception {
                    Pair<String, String> p = Pair.of("x", null); p.setB("SHA-384");
                    return MessageDigest.getInstance(p.getB()); }""");
    }

    @Test
    void setterCalledWhereTheObjectIsPassed() throws Exception {
        assertPairDigest("""
                static void fill(Pair<String, String> p) { p.setB("SHA-384"); }
                static MessageDigest use() throws Exception {
                    Pair<String, String> p = new Pair<>("x", null); fill(p); return MessageDigest.getInstance(p.getB()); }""");
    }

    @Test
    void setterCalledOnTheObjectOfAField() throws Exception {
        assertPairDigest("""
                private final Pair<String, String> f = new Pair<>("x", null);
                void set() { f.setB("SHA-384"); }
                MessageDigest use() throws Exception { return MessageDigest.getInstance(f.getB()); }""");
    }

    /** Artemis' {@code NettyAcceptor}: the getter's result is known before the object it's called on. */
    @Test
    void getterOfAnObjectMadeLater() throws Exception {
        final List<String> digests = pairDigests(
                """
                        static MessageDigest early() throws Exception { return MessageDigest.getInstance(new Pair<>("x", "SHA-1").getB()); }
                        private final String type;
                        User(String t) { Pair<String, String> v = Pair.of("x", t); type = v.getB(); }
                        static MessageDigest load(String n) throws Exception { return MessageDigest.getInstance(n); }
                        MessageDigest run() throws Exception { return load(type); }
                        static MessageDigest use() throws Exception { return new User("SHA-384").run(); }""");
        assertEquals(List.of("SHA-1", "SHA-384"), digests);
    }

    /** It isn't known which pair is passed: one unknown where it's read, not one for each pair made. */
    @Test
    void unknownsPutIntoOtherObjects() throws Exception {
        final Map<String, String> user = pairUser("""
                static Object other(java.util.Map<String, Object> m) { return new Pair<>(m.get("a"), m.get("b")); }
                static MessageDigest load(String n) throws Exception { return MessageDigest.getInstance(n); }
                static MessageDigest use(Pair<String, String> p) throws Exception {
                    return load(p.getB()); }""");
        assertDigests(List.of("orders @ org.app/User.java:7", "unknown @ org.app/User.java:11"), PAIR, user);
    }

    /** A user of pairs, with others that a message's name goes into. */
    private static Map<String, String> pairUser(String code) {
        return Map.of("org/app/User.java", """
                package org.app;
                import java.security.MessageDigest;
                import org.lib.Pair;
                public class User {
                    private static final Pair<Object, Object> OTHER = new Pair<>(null, null);
                    static void queue() {
                        OTHER.setB("orders"); }
                %s
                }
                """.formatted(code));
    }

    private List<String> pairDigests(String code) throws IOException {
        final ArtifactCoordinates app = coords("org.app/app/1.0");
        final Path lib = TestJars.compile(tmp, "lib", PAIR, null);
        return digests(app, Map.of(app, TestJars.compile(tmp, "app", pairUser(code), lib), coords("org.lib/lib/1.0"), lib))
                .stream().map(d -> d.replaceAll(" @.*", "")).toList();
    }

    private void assertPairDigest(String code) throws IOException {
        assertTrue(pairDigests(code).contains("SHA-384"), () -> "SHA-384 isn't found");
    }

    private static final Map<String, String> SINKS = Map.of("org/lib/Sink.java", """
            package org.lib;
            import java.security.MessageDigest;
            public interface Sink {
                void accept(String s) throws Exception;
                class Hash implements Sink {
                    public void accept(String s) throws Exception { MessageDigest.getInstance(s); }
                }
                class Print implements Sink { public void accept(String s) { System.out.println(s); } }
            }
            """);

    /** A cipher passed to a helper of a library, through its interface too, and one a library creates. */
    @Test
    void objectsGivenToAndByTheLibrary() throws Exception {
        final Path lib = TestJars.compile(tmp, "lib", Map.of("org/lib/Ciphers.java", """
                package org.lib;
                import java.security.Key;
                import javax.crypto.Cipher;
                public class Ciphers {
                    public interface Init { void init(Cipher c, Key k) throws Exception; }
                    public static void encrypt(Cipher c, Key k) throws Exception { c.init(Cipher.ENCRYPT_MODE, k); }
                    public static void with(Init i, Cipher c, Key k) throws Exception { i.init(c, k); }
                    public static Cipher create() throws Exception { return Cipher.getInstance("RC4"); }
                }
                """), null);
        final Path app = TestJars.compile(tmp, "app", Map.of("org/app/App.java", """
                package org.app;
                import java.security.Key;
                import javax.crypto.Cipher;
                import org.lib.Ciphers;
                public class App {
                    static void helper(Key k) throws Exception { Ciphers.encrypt(Cipher.getInstance("AES"), k); }
                    static void back(Key k) throws Exception {
                        Ciphers.with((c, x) -> c.init(Cipher.DECRYPT_MODE, x), Cipher.getInstance("DES"), k);
                    }
                    static void created(Key k) throws Exception { Ciphers.create().init(Cipher.ENCRYPT_MODE, k); }
                }
                """), lib);
        final ArtifactCoordinates l = coords("org.lib/lib/1.0");
        final ArtifactCoordinates a = coords("org.app/app/1.0");
        final Map<ArtifactCoordinates, Path> both = Map.of(l, lib, a, app);
        assertEquals(List.of("RC4 [encrypt]"), functions(both, l));
        assertEquals(List.of("AES [encrypt]", "DES-56 [decrypt]"), functions(both, a));
    }

    private static List<String> functions(Map<ArtifactCoordinates, Path> jars, ArtifactCoordinates scanned) throws IOException {
        try (JarCache cache = new JarCache()) {
            return bom(Scans.read(cache, jars).scan(scanned)).getComponents().stream()
                    .filter(c -> c.getCryptoProperties().getAlgorithmProperties() != null)
                    .map(c -> c.getName() + " " + Stream
                            .ofNullable(c.getCryptoProperties().getAlgorithmProperties().getCryptoFunctions())
                            .flatMap(List::stream).map(f -> f.getName()).toList())
                    .sorted().toList();
        }
    }

    @Test
    void defaultMethodOfTheLibrary() throws Exception {
        assertDigests(List.of("SHA-384 @ org.app/User.java:7"), Map.of("org/lib/Named.java", """
                package org.lib;
                public interface Named { default String alg() { return "SHA-384"; } }
                """), Map.of("org/app/User.java", """
                package org.app;
                import org.lib.Named;
                public class User {
                    static class Own implements Named { }

                    static Object use() throws Exception {
                        return java.security.MessageDigest.getInstance(new Own().alg()); }
                }
                """));
    }

    /** What's passed to one of the library's implementations isn't passed to the others. */
    @Test
    void implementationOfTheLibrary() throws Exception {
        final ArtifactCoordinates library = coords("org.lib/lib/1.0");
        final Path lib = TestJars.compile(tmp, "lib", SINKS, null);
        final Path app = TestJars.compile(tmp, "app", Map.of("org/app/User.java", """
                package org.app;
                import org.lib.Sink;
                public class User {
                    static void digest() throws Exception {
                        Sink s = new Sink.Hash(); s.accept("SHA-256"); }
                    static void print() throws Exception {
                        Sink s = new Sink.Print(); s.accept("MD5"); }
                }
                """), lib);
        // the call is the library's, so its scan reports it
        assertEquals(List.of("SHA-256 @ org.app/User.java:5"),
                digests(library, Map.of(coords("org.app/app/1.0"), app, library, lib)));
    }

    /** The library's class has the method, the application's subclass makes it one of its interface. */
    @Test
    void interfaceOfASubclass() throws Exception {
        final ArtifactCoordinates library = coords("org.lib/lib/1.0");
        final Path lib = TestJars.compile(tmp, "lib", Map.of("org/lib/Hash.java", """
                package org.lib;
                public class Hash {
                    public void accept(String s) throws Exception { java.security.MessageDigest.getInstance(s); }
                }
                """), null);
        final Path app = TestJars.compile(tmp, "app", Map.of("org/app/User.java", """
                package org.app;
                public class User {
                    interface Sink { void accept(String s) throws Exception; }
                    static class HashSink extends org.lib.Hash implements Sink { }
                    static void digest(Sink s) throws Exception { s.accept("SHA-256"); }
                    static void make() throws Exception { digest(new HashSink()); }
                }
                """), lib);
        assertEquals(List.of("SHA-256 @ org.app/User.java:5"),
                digests(library, Map.of(coords("org.app/app/1.0"), app, library, lib)));
    }

    private static final Map<String, String> GETTERS = Map.of("org/lib/Algorithm.java", """
            package org.lib;
            public class Algorithm {
                public static final Algorithm FIXED = new Algorithm("SHA-384");
                private final String name;
                private final int size;
                public Algorithm(String name) { this(name, 0); }
                public Algorithm(String name, int size) { this.name = name; this.size = size; }
                public final String getName() { return name; }
                public static Algorithm fixed() { return FIXED; }
                public static Algorithm of(String name) { return new Algorithm(name, 1); }
                static final Algorithm OTHER = new Algorithm("MD5", 2);
            }
            """);

    @Test
    void getterOfAnObjectTheCallerCreates() throws Exception {
        assertGetter("SHA-256 @ org.app/User.java:6", "new Algorithm(\"SHA-256\", 3)");
    }

    /** Stored by a constructor of the library's which the called one delegates to. */
    @Test
    void getterOfAnObjectMadeByADelegatingConstructor() throws Exception {
        assertGetter("SHA-256 @ org.app/User.java:6", "new Algorithm(\"SHA-256\")");
    }

    @Test
    void getterOfAnObjectTheLibraryReturns() throws Exception {
        assertGetter("SHA-384 @ org.lib/Algorithm.java:3", "Algorithm.fixed()");
    }

    @Test
    void getterOfAnObjectInAFieldOfTheLibrary() throws Exception {
        assertGetter("SHA-384 @ org.lib/Algorithm.java:3", "Algorithm.FIXED");
    }

    /** Chosen by the caller, which passes the name to the factory. */
    @Test
    void getterOfAnObjectAFactoryMakes() throws Exception {
        assertGetter("SHA-256 @ org.app/User.java:6", "Algorithm.of(\"SHA-256\")");
    }

    /** Called on this, the only implementation there is runs, though it's in another JAR than the call. */
    @Test
    void nameTheApplicationImplementsForTheLibrary() throws Exception {
        final Map<String, String> library = Map.of("org/lib/Digests.java", """
                package org.lib;
                import java.security.MessageDigest;
                public abstract class Digests {
                    protected abstract String alg();
                    public MessageDigest digest() throws Exception { return MessageDigest.getInstance(alg()); }
                }
                """);
        final Map<String, String> user = Map.of("org/app/User.java", """
                package org.app;
                import org.lib.Digests;
                public class User extends Digests {
                    private String alg = "SHA-256";
                    protected String alg() { return alg; }
                    public static void use() throws Exception { new User().digest(); }
                }
                """);
        final Path lib = TestJars.compile(tmp, "lib", library, null);
        final ArtifactCoordinates scanned = coords("org.lib/lib/1.0");
        assertEquals(List.of("SHA-256 @ org.lib/Digests.java:5"), digests(scanned,
                Map.of(coords("org.app/app/1.0"), TestJars.compile(tmp, "app", user, lib), scanned, lib)));
    }

    /** The name a library's superclass keeps for this, passed to a helper. */
    @Test
    void nameTheLibraryKeepsForThisPassedToAHelper() throws Exception {
        assertDigests(List.of("SHA-256 @ org.app/User.java:7"), Map.of("org/lib/Named.java", """
                package org.lib;
                public abstract class Named {
                    private final String alg;
                    protected Named(String alg) { this.alg = alg; }
                    protected final String alg() { return alg; }
                }
                """), Map.of("org/app/User.java", """
                package org.app;
                import java.security.MessageDigest;
                import org.lib.Named;
                public class User {
                    static void make(String alg) throws Exception { MessageDigest.getInstance(alg); }
                    static final class Digest extends Named {
                        Digest() { super("SHA-256"); }
                        void use() throws Exception { make(alg()); }
                    }
                    static final class Label extends Named {
                        Label() { super("MD5"); }
                        void print() { System.out.println(alg()); }
                    }
                    public static void digest() throws Exception { new Digest().use(); new Label().print(); }
                }
                """));
    }

    private void assertGetter(String expected, String algorithm) throws IOException {
        assertDigests(List.of(expected), GETTERS, Map.of("org/app/User.java", """
                package org.app;
                import java.security.MessageDigest;
                import org.lib.Algorithm;
                public class User {
                    public static MessageDigest digest() throws Exception {
                        return MessageDigest.getInstance(%s.getName());
                    }
                }
                """.formatted(algorithm)));
    }

    /** Keycloak's JWE encryption, which a client bundles: each JAR's copy of a class uses the cipher the library makes. */
    @Test
    void classSeveralJarsHaveUsesAnObjectOfTheLibrary() throws Exception {
        final Path lib = TestJars.compile(tmp, "lib", Map.of("org/lib/Ciphers.java", """
                package org.lib;
                import javax.crypto.Cipher;
                public class Ciphers {
                    public static Cipher gcm() throws Exception { return Cipher.getInstance("AES/GCM/NoPadding"); }
                }
                """), null);
        final Map<String, String> user = Map.of("org/app/User.java", """
                package org.app;
                import java.security.Key;
                import javax.crypto.Cipher;
                import javax.crypto.spec.GCMParameterSpec;
                import org.lib.Ciphers;
                public class User {
                    public static void encrypt(Key key, byte[] iv) throws Exception {
                        Cipher c = Ciphers.gcm();
                        c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
                    }
                }
                """);
        final ArtifactCoordinates library = coords("org.lib/lib/1.0");
        try (JarCache cache = new JarCache()) {
            final Bom bom = bom(Scans.read(cache, Map.of(library, lib,
                    coords("org.app/app/1.0"), TestJars.compile(tmp, "app", user, lib),
                    coords("org.app/client/1.0"), TestJars.compile(tmp, "client", user, lib))).scan(library));
            assertEquals(List.of("initialization-vector@AES-GCM @ org.app/app/1.0/org/app/User.java:9",
                    "initialization-vector@AES-GCM @ org.app/client/1.0/org/app/User.java:9"),
                    names(bom).stream().filter(n -> n.startsWith("init")).sorted().toList());
        }
    }

    /** Asserts the digests {@code MessageDigest.getInstance(name)} gives with the table in the same JAR and in another. */
    private void assertDigests(List<String> expected, String name) throws IOException {
        final Map<String, String> user = Map.of("org/app/User.java", """
                package org.app;
                import java.security.MessageDigest;
                import org.lib.Registry;
                public class User {
                    public static MessageDigest digest() throws Exception {
                        return MessageDigest.getInstance(%s);
                    }
                }
                """.formatted(name));
        assertDigests(expected, TABLE, user);
    }

    /** Asserts the digests of a user of a library, in the same JAR and in another. */
    private void assertDigests(List<String> expected, Map<String, String> library, Map<String, String> user)
            throws IOException {
        assertDigests("org.app/app/1.0", expected, library, user);
    }

    /** As {@link #assertDigests(List, Map, Map)}, the digests being in the JAR given where there are two. */
    private void assertDigests(String in, List<String> expected, Map<String, String> library, Map<String, String> user)
            throws IOException {
        final Map<String, String> all = new HashMap<>(library);
        all.putAll(user);
        final ArtifactCoordinates app = coords("org.app/app/1.0");
        final Path lib = TestJars.compile(tmp, "lib", library, null);
        assertEquals(expected, digests(app, Map.of(app, TestJars.compile(tmp, "all", all, null))), "one JAR");
        assertEquals(expected, digests(coords(in), Map.of(app, TestJars.compile(tmp, "app", user, lib),
                coords("org.lib/lib/1.0"), lib)), "two JARs");
    }

    private static List<String> digests(ArtifactCoordinates app, Map<ArtifactCoordinates, Path> jars) throws IOException {
        try (JarCache cache = new JarCache()) {
            final Bom bom = bom(Scans.read(cache, jars).scan(app));
            // the location without its JAR, which is what differs
            return bom.getComponents() == null ? List.of()
                    : names(bom).stream().map(n -> n.replaceAll("@ .*/org/(app|lib)/", "@ org.$1/")).toList();
        }
    }
}
