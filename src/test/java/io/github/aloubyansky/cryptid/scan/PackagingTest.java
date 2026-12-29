package io.github.aloubyansky.cryptid.scan;

import static io.github.aloubyansky.cryptid.scan.BytecodeScannerTest.bom;
import static io.github.aloubyansky.cryptid.scan.BytecodeScannerTest.coords;
import static io.github.aloubyansky.cryptid.scan.BytecodeScannerTest.names;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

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
        final Map<String, String> all = new HashMap<>(library);
        all.putAll(user);
        final ArtifactCoordinates app = coords("org.app/app/1.0");
        final Path lib = TestJars.compile(tmp, "lib", library, null);
        assertEquals(expected, digests(app, Map.of(app, TestJars.compile(tmp, "all", all, null))), "one JAR");
        assertEquals(expected, digests(app, Map.of(app, TestJars.compile(tmp, "app", user, lib),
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
