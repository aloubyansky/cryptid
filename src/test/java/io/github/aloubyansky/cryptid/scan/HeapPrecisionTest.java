package io.github.aloubyansky.cryptid.scan;

import static io.github.aloubyansky.cryptid.scan.BytecodeScannerTest.jar;
import static io.github.aloubyansky.cryptid.scan.BytecodeScannerTest.names;
import static io.github.aloubyansky.cryptid.scan.BytecodeScannerTest.scanWithCallers;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Property;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The precision cases of the heap abstraction (see {@code docs/heap-abstraction.md}): values kept in
 * fields of objects, and objects kept in a map. Fields are merged over all objects today, so each
 * case pins today's result, an over-approximation, next to the precise one. A change that makes a
 * case precise fails it on purpose, so that the case is updated deliberately.
 *
 * <p>
 * Results are {@code asset @ location:line}, located where the value is chosen.
 */
class HeapPrecisionTest {

    private static final String AT = " @ org.acme/hash/1.0/org/acme/hash/";
    /** The keys a key pair generator also reports, named by their type and algorithm. */
    private static final String RSA_PUBLIC_KEY = "public-key@RSA";
    private static final String RSA_PRIVATE_KEY = "private-key@RSA";

    @TempDir
    Path tmp;

    private static final String HOLDER = """
            package org.acme.hash;

            class Holder {
                final String algorithm;

                Holder(String algorithm) {
                    this.algorithm = algorithm;
                }
            }
            """;

    private static final String TWO_HOLDERS = """
            package org.acme.hash;

            import java.security.MessageDigest;

            public class TwoHolders {
                public static MessageDigest a() throws Exception {
                    Holder h = new Holder("SHA-256");
                    return MessageDigest.getInstance(h.algorithm);
                }

                public static String label() {
                    Holder h = new Holder("SHA-1");
                    return h.algorithm;
                }
            }
            """;

    /**
     * Two objects of one class: one's value is an algorithm, the other's a label never passed to a
     * crypto API. Precise: only the first is reported, since fields are read per allocation site.
     */
    @Test
    void fieldsOfTwoObjects() throws Exception {
        pin(scan("two-holders", Map.of("Holder", HOLDER, "TwoHolders", TWO_HOLDERS)),
                List.of("SHA-256" + AT + "TwoHolders.java:7"),
                List.of("SHA-256" + AT + "TwoHolders.java:7"));
    }

    private static final String CONFIG = """
            package org.acme.hash;

            class Config {
                private String algorithm;

                void setAlgorithm(String algorithm) {
                    this.algorithm = algorithm;
                }

                String algorithm() {
                    return algorithm;
                }
            }
            """;

    private static final String SETTERS = """
            package org.acme.hash;

            import java.security.MessageDigest;

            public class Setters {
                public static MessageDigest a() throws Exception {
                    Config c = new Config();
                    c.setAlgorithm("SHA-384");
                    return MessageDigest.getInstance(c.algorithm());
                }

                public static String label() {
                    Config c = new Config();
                    c.setAlgorithm("SHA-1");
                    return c.algorithm();
                }
            }
            """;

    /**
     * Values set through a setter and read through a getter, per object as for constructors. The
     * getter isn't an exact method, but its receiver's objects are of one class, which runs it:
     * the call dispatches by that class. Before, nothing was found, a miss.
     */
    @Test
    void settersOfTwoObjects() throws Exception {
        pin(scan("setters", Map.of("Config", CONFIG, "Setters", SETTERS)),
                List.of("SHA-384" + AT + "Setters.java:8"),
                List.of("SHA-384" + AT + "Setters.java:8"));
    }

    private static final String FACTORY = """
            package org.acme.hash;

            import java.security.MessageDigest;

            public class Factory {
                static Holder of(String algorithm) {
                    return new Holder(algorithm);
                }

                public static MessageDigest a() throws Exception {
                    return MessageDigest.getInstance(of("SHA-256").algorithm);
                }

                public static String label() {
                    return of("SHA-1").algorithm;
                }
            }
            """;

    /**
     * Objects created by one factory method: one allocation site, so fields per site alone merged
     * them. An object the factory's call returns keeps that call, one level of context, whose
     * arguments are the factory's parameters for it: the value is chosen there.
     */
    @Test
    void factoryObjects() throws Exception {
        pin(scan("factory", Map.of("Holder", HOLDER, "Factory", FACTORY)),
                List.of("SHA-256" + AT + "Factory.java:11"),
                List.of("SHA-256" + AT + "Factory.java:11"));
    }

    private static final String ALGORITHM = """
            package org.acme.hash;

            class Algorithm {
                final String jceName;

                Algorithm(String jceName) {
                    this.jceName = jceName;
                }
            }
            """;

    private static final String REGISTRY = """
            package org.acme.hash;

            import java.security.MessageDigest;
            import java.util.HashMap;
            import java.util.Map;

            public class Registry {
                private static final Map<String, Algorithm> ALGORITHMS = new HashMap<>();

                static {
                    ALGORITHMS.put("urn:sha256", new Algorithm("SHA-256"));
                    ALGORITHMS.put("urn:sha512", new Algorithm("SHA-512"));
                    ALGORITHMS.put("urn:md5", new Algorithm("MD5"));
                }

                static String translate(String uri) {
                    return ALGORITHMS.get(uri).jceName;
                }

                public static MessageDigest known() throws Exception {
                    return MessageDigest.getInstance(translate("urn:sha256"));
                }

                public static MessageDigest fromDocument(String uri) throws Exception {
                    return MessageDigest.getInstance(translate(uri));
                }
            }
            """;

    /**
     * xmlsec's {@code JCEMapper}: objects registered in a map under constant keys, looked up with a
     * constant key ({@code known}) or a key from a document ({@code fromDocument}). Precise: the
     * registered row for the constant key, and unknown for the document's, at the lookup. Before fields
     * per allocation site, every row was reported; with them alone, a lookup's result was of
     * unknown origin, and neither lookup reported a row. With maps by contract, the key passed to
     * {@code translate} is the lookup's, resolved at the call.
     */
    @Test
    void registryLookups() throws Exception {
        pin(scan("registry", Map.of("Algorithm", ALGORITHM, "Registry", REGISTRY)),
                List.of("SHA-256" + AT + "Registry.java:11", "unknown" + AT + "Registry.java:25"),
                List.of("SHA-256" + AT + "Registry.java:11", "unknown" + AT + "Registry.java:25"));
    }

    private static final String DELEGATING_ALGORITHM = """
            package org.acme.hash;

            class Algorithm {
                final String jceName;

                Algorithm(String jceName) {
                    this(jceName, 0);
                }

                Algorithm(String jceName, int keyLength) {
                    this.jceName = jceName;
                }
            }
            """;

    /**
     * The registry's rows made by a constructor calling another, as most of {@code JCEMapper}'s are.
     * The rows were found, but not the call storing their name, since a scan didn't interpret the
     * constructor delegating to the one that stores it: every row was reported.
     */
    @Test
    void registryRowsOfADelegatingConstructor() throws Exception {
        pin(scan("delegating", Map.of("Algorithm", DELEGATING_ALGORITHM, "Registry", REGISTRY)),
                List.of("SHA-256" + AT + "Registry.java:11", "unknown" + AT + "Registry.java:25"),
                List.of("SHA-256" + AT + "Registry.java:11", "unknown" + AT + "Registry.java:25"));
    }

    private static final String SUBCLASSES = """
            package org.acme.hash;

            import java.security.MessageDigest;

            public class Subclasses {
                public static MessageDigest a() throws Exception {
                    Holder h = new Sha256();
                    return MessageDigest.getInstance(h.algorithm);
                }

                public static String label() {
                    Holder h = new Sha1();
                    return h.algorithm;
                }
            }
            """;

    private static String subclassOfHolder(String name, String algorithm) {
        return """
                package org.acme.hash;

                class %s extends Holder {
                    %s() {
                        super("%s");
                    }
                }
                """.formatted(name, name, algorithm);
    }

    /**
     * Objects of subclasses, each passing its value to the superclass's constructor storing it: chosen
     * in the subclass, as the call creating the object says nothing of it.
     */
    @Test
    void fieldsStoredByASuperclassConstructor() throws Exception {
        pin(scan("subclasses",
                Map.of("Holder", HOLDER, "Subclasses", SUBCLASSES, "Sha256", subclassOfHolder("Sha256", "SHA-256"),
                        "Sha1", subclassOfHolder("Sha1", "SHA-1"))),
                List.of("SHA-256" + AT + "Sha256.java:5"),
                List.of("SHA-256" + AT + "Sha256.java:5"));
    }

    /**
     * A base class looking its algorithm up by a key each subclass gives, as xmlsec's {@code
     * SignatureBaseRSA} does for 17 of them.
     *
     * @param subclasses their number
     */
    private Bom lookupsBySubclasses(int subclasses) throws Exception {
        final StringBuilder rows = new StringBuilder();
        final Map<String, String> sources = new HashMap<>(Map.of("Algorithm", ALGORITHM));
        for (int i = 0; i < subclasses; i++) {
            rows.append("ALGORITHMS.put(\"urn:%d\", new Algorithm(\"SHA-256\"));\n".formatted(i));
            sources.put("Digests" + i, """
                    package org.acme.hash;

                    public class Digests%d extends Digests {
                        public Digests%d() throws Exception {
                        }

                        String uri() {
                            return "urn:%d";
                        }
                    }
                    """.formatted(i, i, i));
        }
        sources.put("Digests", """
                package org.acme.hash;

                import java.security.MessageDigest;
                import java.util.HashMap;
                import java.util.Map;

                public abstract class Digests {
                    private static final Map<String, Algorithm> ALGORITHMS = new HashMap<>();

                    static {
                        ALGORITHMS.put("urn:other", new Algorithm("MD5"));
                """ + rows + """
                    }

                    final MessageDigest digest;

                    Digests() throws Exception {
                        digest = MessageDigest.getInstance(translate(uri()));
                    }

                    abstract String uri();

                    static String translate(String uri) {
                        return ALGORITHMS.get(uri).jceName;
                    }
                }
                """);
        return scan("subclasses" + subclasses, sources);
    }

    /** One more than the constants tracked before, which gave nothing. */
    @Test
    void lookupByTheKeysOfManySubclasses() throws Exception {
        final List<String> found = names(lookupsBySubclasses(17));
        assertEquals(17, found.size(), found.toString());
        assertTrue(found.stream().allMatch(n -> n.startsWith("SHA-256 @ ")), found.toString());
    }

    /** More keys than are tracked: nothing is looked up, and the limit is said to be why. */
    @Test
    void lookupByTooManyKeysSaysSo() throws Exception {
        final Bom bom = lookupsBySubclasses(70);
        assertEquals(1, names(bom).size(), names(bom).toString());
        assertTrue(names(bom).get(0).startsWith("unknown @ "), names(bom).toString());
        final List<String> causes = bom.getComponents().stream()
                .flatMap(c -> c.getProperties() == null ? Stream.empty() : c.getProperties().stream())
                .filter(p -> p.getName().equals("cryptid:unresolved"))
                .map(Property::getValue)
                .toList();
        assertTrue(causes.stream().anyMatch(c -> c.contains("limit too-many")), causes.toString());
    }

    private static final String LIBRARY_API = """
            package org.acme.hash;

            import java.security.MessageDigest;

            public class Api {
                private final String algorithm;

                private Api(String algorithm) {
                    this.algorithm = algorithm;
                }

                public static Api sha256() {
                    return new Api("SHA-256");
                }

                public MessageDigest digest() throws Exception {
                    return MessageDigest.getInstance(algorithm);
                }
            }
            """;

    /**
     * A library's object handed out by a public method and used by a public method, with no caller
     * in the JAR: the receiver of {@code digest} is the objects its callers call it on, and it has
     * none. It's a provision: which algorithm is reported where a caller in another JAR resolves it,
     * as decided on 2026-11-28, and the library alone says that nothing calls it. Before reads on the receiver were resolved
     * through
     * the callers' objects, the value came from every caller of the constructor.
     */
    @Test
    void libraryObjectWithoutCallers() throws Exception {
        final Bom bom = scan("api", Map.of("Api", LIBRARY_API));
        final List<String> unknown = List.of("unknown" + AT + "Api.java:17");
        pin(bom, unknown, unknown);
        final List<String> causes = bom.getComponents().get(0).getProperties().stream()
                .filter(p -> p.getName().equals("cryptid:unresolved")).map(Property::getValue).toList();
        assertTrue(causes.size() == 1 && causes.get(0).contains("no-callers"), causes.toString());
    }

    private static final String KIND = """
            package org.acme.hash;

            import java.util.Arrays;

            enum Kind {
                RSA("RSA", "1.2.840.113549.1.1.1"),
                EC("EC", "1.2.840.10045.2.1");

                private final String name;
                private final String oid;

                Kind(String name, String oid) {
                    this.name = name;
                    this.oid = oid;
                }

                String getName() {
                    return name;
                }

                static Kind byOid(String oid) {
                    return Arrays.stream(values()).filter(k -> k.oid.equals(oid)).findFirst().orElse(null);
                }
            }
            """;

    private static final String KEYS = """
            package org.acme.hash;

            import java.security.KeyPairGenerator;

            public class Keys {
                public static KeyPairGenerator rsa() throws Exception {
                    return KeyPairGenerator.getInstance(Kind.RSA.getName());
                }

                public static KeyPairGenerator fromDocument(String oid) throws Exception {
                    return KeyPairGenerator.getInstance(Kind.byOid(oid).getName());
                }
            }
            """;

    /**
     * xmlsec's {@code KeyUtils.KeyType}: an enum's getter returning a field, called on a constant
     * ({@code rsa}) and on the result of a lookup ({@code fromDocument}). Precise: the constant's
     * name, and nothing chosen for the lookup. The getter's read is on its receiver, which the
     * call replaces with the call's: an enum constant is the object its {@code <clinit>} allocates.
     * Before reads on the receiver, both calls reported both constants. A key pair generator's
     * asset is the algorithm, e.g. {@code RSA}, and its keys, {@code public-key@RSA} and {@code private-key@RSA}: no size,
     * as none is given.
     */
    @Test
    void getterOfEnumConstants() throws Exception {
        // the lookup's: an unknown key pair generator with its keys, chosen by the document
        final List<String> rsa = List.of("RSA" + AT + "Kind.java:6", RSA_PRIVATE_KEY + AT + "Kind.java:6",
                "private-key@unknown" + AT + "Keys.java:11", RSA_PUBLIC_KEY + AT + "Kind.java:6",
                "public-key@unknown" + AT + "Keys.java:11", "unknown" + AT + "Keys.java:11");
        pin(scan("kind", Map.of("Kind", KIND, "Keys", KEYS)), rsa, rsa);
    }

    private Bom scan(String name, Map<String, String> sources) throws Exception {
        return scanWithCallers(jar(tmp, name, sources));
    }

    /**
     * Pins today's result of a case. Fails when the result changes, and says so when it became the
     * precise one.
     */
    private static void pin(Bom bom, List<String> today, List<String> precise) {
        final List<String> actual = bom.getComponents() == null ? List.of() : names(bom);
        if (!today.equals(precise)) {
            assertNotEquals(precise, actual, "now precise: update the case");
        }
        assertEquals(today, actual);
    }
}
