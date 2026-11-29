package io.github.aloubyansky.cryptid.scan;

import static io.github.aloubyansky.cryptid.scan.BytecodeScannerTest.jar;
import static io.github.aloubyansky.cryptid.scan.BytecodeScannerTest.names;
import static io.github.aloubyansky.cryptid.scan.BytecodeScannerTest.scanWithCallers;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.cyclonedx.model.Bom;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The precision cases of the heap abstraction (see {@code docs/heap-abstraction.md}): values kept in
 * fields of objects, and objects kept in a map. Fields are merged over all objects today, so each
 * case pins today's result, an over-approximation, next to the precise one. A change that makes a
 * case precise fails it on purpose, so that the case is updated deliberately.
 *
 * <p>Results are {@code asset @ location:line}, located where the value is chosen.
 */
class HeapPrecisionTest {

    private static final String AT = " @ org.acme/hash/1.0/org/acme/hash/";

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
     * crypto API. Precise: only the first is reported. Option A step 1, fields per allocation site,
     * makes it precise.
     */
    @Test
    void fieldsOfTwoObjects() throws Exception {
        pin(scan("two-holders", Map.of("Holder", HOLDER, "TwoHolders", TWO_HOLDERS)),
                List.of("SHA-1" + AT + "TwoHolders.java:12", "SHA-256" + AT + "TwoHolders.java:7"),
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
     * Values set through a setter and read through a getter, per object as for constructors. Today
     * nothing is found: the getter's value isn't resolved to the setter's callers, a miss rather
     * than an over-approximation.
     */
    @Test
    void settersOfTwoObjects() throws Exception {
        pin(scan("setters", Map.of("Config", CONFIG, "Setters", SETTERS)),
                List.of(),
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
     * Objects created by one factory method: one allocation site, so fields per site alone still
     * merge them. Precise with one level of caller context, which comes only if Keycloak shows it
     * matters.
     */
    @Test
    void factoryObjects() throws Exception {
        pin(scan("factory", Map.of("Holder", HOLDER, "Factory", FACTORY)),
                List.of("SHA-1" + AT + "Factory.java:15", "SHA-256" + AT + "Factory.java:11"),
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
     * registered row for the constant key, and nothing chosen for the document's. Needs maps by
     * contract, option A step 2; with step 1 alone both lookups are of unknown origin.
     */
    @Test
    void registryLookups() throws Exception {
        pin(scan("registry", Map.of("Algorithm", ALGORITHM, "Registry", REGISTRY)),
                List.of("MD5" + AT + "Registry.java:13", "SHA-256" + AT + "Registry.java:11",
                        "SHA-512" + AT + "Registry.java:12"),
                List.of("SHA-256" + AT + "Registry.java:11"));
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
     * in the JAR: the receiver of {@code digest} is of unknown origin there. Today the value comes
     * from the constructor's callers. With objects per site, it's a provision: reported where a
     * caller in another JAR resolves it, as decided on 2026-11-28, and not from the library alone.
     */
    @Test
    void libraryObjectWithoutCallers() throws Exception {
        pin(scan("api", Map.of("Api", LIBRARY_API)),
                List.of("SHA-256" + AT + "Api.java:13"),
                List.of());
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
