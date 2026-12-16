package io.github.aloubyansky.cryptid.bytecode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;

import javax.tools.ToolProvider;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Checks values the interpreter resolves across methods. */
class AnalyzerTest {

    private static final String RETURNS = """
            package org.acme;

            import java.security.MessageDigest;
            import java.security.Signature;
            import javax.crypto.Cipher;

            public class Returns {
                enum Alg { RS256, RS384, PS256 }

                // a mapping method: each branch returns a constant
                public static String javaName(Alg alg) {
                    switch (alg) {
                        case RS256: return "SHA256withRSA";
                        case RS384: return "SHA384withRSA";
                        case PS256: return "SHA256withRSAandMGF1";
                        default: throw new IllegalArgumentException();
                    }
                }

                public static Signature signature(Alg alg) throws Exception {
                    return Signature.getInstance(javaName(alg));
                }

                // returns its parameter: the caller's argument is the result
                private static String same(String s) {
                    return s;
                }

                public static Cipher cipher() throws Exception {
                    return Cipher.getInstance(same("AES/GCM/NoPadding"));
                }

                // overridable: what the analyzed overrides return, this one only
                protected String digestName() {
                    return "SHA-1";
                }

                public MessageDigest digest() throws Exception {
                    return MessageDigest.getInstance(digestName());
                }

                // final: can't be overridden
                protected final String finalDigestName() {
                    return "SHA-512";
                }

                public MessageDigest finalDigest() throws Exception {
                    return MessageDigest.getInstance(finalDigestName());
                }
            }
            """;

    private static final String FIELDS = """
            package org.acme;

            import java.security.MessageDigest;

            public class Holder {
                private final String alg;

                public Holder(String alg) {
                    this.alg = alg;
                }

                public byte[] hash(String text) throws Exception {
                    return MessageDigest.getInstance(alg).digest(text.getBytes());
                }

                public static byte[] run() throws Exception {
                    return new Holder("SHA-256").hash("MD5");
                }
            }
            """;

    private static final String REFS = """
            package org.acme;

            import java.security.MessageDigest;
            import java.util.concurrent.Callable;
            import java.util.function.Supplier;

            public class Refs {
                Supplier<StringBuilder> constructor() { return StringBuilder::new; }
                Callable<MessageDigest> viaLambda() { return () -> MessageDigest.getInstance("SHA-256"); }
                String concat(int i) { return "n" + i; }
            }
            """;

    private static final String CAUSES = """
            package org.acme;

            import java.security.MessageDigest;
            import java.util.Map;
            import java.util.function.Function;

            class Causes {
                enum Alg { SHA256 }

                private String unset;

                MessageDigest call() throws Exception { return MessageDigest.getInstance(System.getenv("ALG")); }
                MessageDigest lookup(Map<String, String> m, String key) throws Exception { return MessageDigest.getInstance(m.get(key)); }
                MessageDigest field() throws Exception { return MessageDigest.getInstance(unset); }
                MessageDigest concatenation(int bits) throws Exception { return MessageDigest.getInstance("SHA-" + bits); }
                MessageDigest concatenationOfCall() throws Exception { return MessageDigest.getInstance("SHA-" + System.getenv("BITS")); }
                MessageDigest stringOperation() throws Exception { return MessageDigest.getInstance(System.getenv("ALG").toUpperCase()); }
                MessageDigest element(String[] names) throws Exception { return MessageDigest.getInstance(names[0]); }
                MessageDigest partly(boolean b) throws Exception { return MessageDigest.getInstance(b ? "SHA-256" : System.getenv("ALG")); }
                MessageDigest constant() throws Exception { return MessageDigest.getInstance("SHA-256"); }
                MessageDigest nullName() throws Exception { return MessageDigest.getInstance((String) null); }
                MessageDigest partlyConcatenated(boolean b) throws Exception { return MessageDigest.getInstance("SHA-" + (b ? "256" : System.getenv("BITS"))); }
                MessageDigest partlyUpperCased(boolean b) throws Exception { return MessageDigest.getInstance((b ? "sha-256" : System.getenv("ALG")).toUpperCase()); }
                MessageDigest partlyValueOf(boolean b) throws Exception { return MessageDigest.getInstance(String.valueOf((Object) (b ? "SHA-256" : System.getenv("ALG")))); }
                MessageDigest built(int bits) throws Exception { return MessageDigest.getInstance(new StringBuilder("SHA-").append(bits).toString()); }
                MessageDigest filled() throws Exception {
                    final String[] names = new String[1];
                    java.util.Arrays.fill(names, System.getenv("ALG"));
                    return MessageDigest.getInstance(names[0]);
                }
                Object enumConstant() { return Alg.SHA256; }
                Function<String, MessageDigest> reference() { return Causes::digest; }
                static MessageDigest digest(String name) { return null; }
            }
            """;

    @TempDir
    Path tmp;

    @Test
    void valuesNothingIsKnownAboutSayWhy() throws Exception {
        final List<Analyzer.MethodResult> methods = analyze("org/acme/Causes.java", CAUSES);
        assertCauses(methods, "call", "call java/lang/System.getenv");
        assertCauses(methods, "lookup", "lookup java/util/Map.get");
        assertCauses(methods, "field", "field org/acme/Causes.unset");
        // an operation on constants and parameters not folded is the analysis's gap; on a value
        // chosen elsewhere, it keeps that value's cause
        assertCauses(methods, "concatenation", "computed concatenation");
        assertCauses(methods, "concatenationOfCall", "call java/lang/System.getenv");
        assertCauses(methods, "stringOperation", "call java/lang/System.getenv");
        assertCauses(methods, "element", "array element");
        // null says it's the null literal: a reader finds that at the line, e.g. a return for no algorithm
        assertCauses(methods, "nullName", "computed null literal");
        // a value partly known is open, and says what else it may be
        assertCauses(methods, "partly", "call java/lang/System.getenv");
        assertEquals(Set.of("SHA-256"), arg(methods, "partly", "getInstance"));
        assertCauses(methods, "constant");
        assertEquals(AVal.Completeness.EXACT, call(methods, "constant", "getInstance").args()[0].completeness());
        // an object, e.g. the builder a string is built in, or an array an element is read from,
        // isn't why what's derived from it is unknown: the operation is
        assertCauses(methods, "built", "computed java/lang/StringBuilder.append");
        assertCauses(methods, "filled", "array element");
        // an enum's constants are all they are; another object says what it is
        assertEquals(Set.of(),
                methods.stream().filter(r -> r.method().startsWith("org/acme/Causes$Alg.<clinit>")).findFirst().orElseThrow()
                        .calls().stream()
                        .filter(c -> c.name().equals("<init>")).findFirst().orElseThrow().receiver().causes());
        // a method reference's arguments are whatever calls the functional interface passes
        assertEquals(List.of("call java/util/function/Function.apply"), call(methods, "reference", "digest").args()[0].causes()
                .stream().map(u -> u.kind().label() + " " + u.detail()).toList());
        // where each was lost: the method and the instruction
        final AVal.Unknown u = call(methods, "call", "getInstance").args()[0].causes().iterator().next();
        assertEquals("org/acme/Causes.call()Ljava/security/MessageDigest;", u.method());
        assertTrue(u.line() > 0);
    }

    /**
     * A string operation on a value that's one constant or something nothing is known about isn't
     * folded on the constant alone: that would leave the result exactly what the constant gives,
     * and drop what else it may be.
     */
    @Test
    void partlyKnownValuesStayOpenThroughStringOperations() throws Exception {
        final List<Analyzer.MethodResult> methods = analyze("org/acme/Causes.java", CAUSES);
        assertCauses(methods, "partlyConcatenated", "call java/lang/System.getenv");
        assertCauses(methods, "partlyUpperCased", "call java/lang/System.getenv");
        assertCauses(methods, "partlyValueOf", "call java/lang/System.getenv");
    }

    private static void assertCauses(List<Analyzer.MethodResult> methods, String caller, String... expected) {
        final AVal v = call(methods, caller, "getInstance").args()[0];
        assertEquals(List.of(expected), v.causes().stream().map(u -> u.kind().label() + " " + u.detail()).toList(),
                caller + " " + v);
    }

    @Test
    void methodReferencesAreCallSites() throws Exception {
        final List<Analyzer.MethodResult> methods = analyze("org/acme/Refs.java", REFS);
        final CallSite cs = call(methods, "constructor", "<init>");
        assertEquals("java/lang/StringBuilder", cs.owner());
        assertEquals("()V", cs.descriptor());
        assertFalse(cs.isStatic());
        // a lambda's body is a method of its own, and its calls are that method's
        assertEquals(List.of(), result(methods, "viaLambda").calls());
        assertEquals("getInstance", result(methods, "lambda$viaLambda$").calls().get(0).name());
        assertEquals(List.of(), result(methods, "concat").calls());
    }

    private static Analyzer.MethodResult result(List<Analyzer.MethodResult> methods, String name) {
        return methods.stream().filter(r -> r.method().contains("." + name)).findFirst().orElseThrow();
    }

    @Test
    void constantsReturnedByMethodsReachCallSites() throws Exception {
        final List<Analyzer.MethodResult> methods = analyze("org/acme/Returns.java", RETURNS);
        assertEquals(Set.of("SHA256withRSA", "SHA384withRSA", "SHA256withRSAandMGF1"),
                arg(methods, "signature", "getInstance"));
        assertEquals(Set.of("AES/GCM/NoPadding"), arg(methods, "cipher", "getInstance"));
        assertEquals(Set.of("SHA-1"), arg(methods, "digest", "getInstance"));
        assertEquals(Set.of("SHA-512"), arg(methods, "finalDigest", "getInstance"));
    }

    /**
     * A field set from the constructor's parameter isn't the reading method's parameter: its value
     * mustn't resolve from the reading method's callers ({@code "MD5"} here), but from the
     * constructor's.
     */
    @Test
    void fieldsCarryTheStoringMethodsParameters() throws Exception {
        final List<Analyzer.MethodResult> methods = analyze("org/acme/Holder.java", FIELDS);
        final CallSite cs = call(methods, "hash", "getInstance");
        assertEquals(0, cs.args()[0].params(), cs.args()[0].toString());
        // but the constructor's parameter it was stored from, read on the receiver: a call to the
        // method on an object would resolve it through that object
        assertEquals(Set.of(new AVal.StoredParam("org/acme/Holder.<init>(Ljava/lang/String;)V", 0, List.of(AVal.RECEIVER))),
                cs.args()[0].stored());
    }

    private static final String CLASS_NAMES = """
            package org.acme;

            import java.security.MessageDigest;
            import java.util.Map;

            public class Names {
                // Bouncy Castle's mappings name their SPI classes this way
                private static final String PREFIX = Names.class.getName();

                static class SHA256 {}

                void register(Map<String, String> services) {
                    services.put("MessageDigest.SHA-256", PREFIX + "$SHA256");
                }

                MessageDigest simple() throws Exception {
                    return MessageDigest.getInstance(SHA256.class.getSimpleName());
                }

                MessageDigest unknown(Class<?> c) throws Exception {
                    return MessageDigest.getInstance(c.getName());
                }
            }
            """;

    /** {@code X.class.getName()} is a constant; the name of a class known only at run time isn't. */
    @Test
    void namesOfClassLiteralsAreConstants() throws Exception {
        final List<Analyzer.MethodResult> methods = analyze("org/acme/Names.java", CLASS_NAMES);
        assertEquals(Set.of("org.acme.Names$SHA256"), call(methods, "register", "put").args()[1].consts());
        assertEquals(Set.of("SHA256"), arg(methods, "simple", "getInstance"));
        assertEquals(Set.of(), arg(methods, "unknown", "getInstance"));
    }

    private static final String ARRAYS = """
            package org.acme;

            import java.security.KeyFactory;
            import java.util.Arrays;
            import javax.net.ssl.SSLParameters;

            public class Tables {
                private static final String[] PRIVATE_TABLE = {"RSA", "EC"};
                public static final String[] PUBLIC_TABLE = {"DSA"};
                private static final String[] LEAKED_TABLE = {"XDH"};

                void local() throws Exception {
                    for (String alg : new String[] {"RSA", "EC"}) {
                        KeyFactory.getInstance(alg);
                    }
                }

                void passedBefore() throws Exception {
                    final String[] algs = {"RSA"};
                    Arrays.sort(algs);
                    KeyFactory.getInstance(algs[0]);
                }

                void passedAfter() throws Exception {
                    final String[] algs = {"RSA"};
                    KeyFactory.getInstance(algs[0]);
                    Arrays.sort(algs);
                }

                void privateTable() throws Exception {
                    KeyFactory.getInstance(PRIVATE_TABLE[0]);
                }

                void publicTable() throws Exception {
                    KeyFactory.getInstance(PUBLIC_TABLE[0]);
                }

                void leakedTable() throws Exception {
                    KeyFactory.getInstance(LEAKED_TABLE[0]);
                }

                String[] leak() {
                    return LEAKED_TABLE;
                }

                void protocols(SSLParameters p) {
                    p.setProtocols(new String[] {"TLSv1.3"});
                }
            }
            """;

    /**
     * An array's elements are what its creating method stores into them: exact where that method
     * reads them before the array leaves it, or other methods read them through a private field no
     * method lets leave; open elsewhere. An array passed to a call is its elements' value there.
     */
    @Test
    void arrayElementsAreFollowedWhereNoOtherCodeWritesThem() throws Exception {
        final List<Analyzer.MethodResult> methods = analyze("org/acme/Tables.java", ARRAYS);
        assertElement(methods, "local", Set.of("RSA", "EC"), AVal.Completeness.EXACT);
        assertElement(methods, "passedBefore", Set.of("RSA"), AVal.Completeness.OPEN);
        assertElement(methods, "passedAfter", Set.of("RSA"), AVal.Completeness.EXACT);
        assertElement(methods, "privateTable", Set.of("RSA", "EC"), AVal.Completeness.EXACT);
        assertElement(methods, "publicTable", Set.of("DSA"), AVal.Completeness.OPEN);
        assertElement(methods, "leakedTable", Set.of("XDH"), AVal.Completeness.OPEN);
        final AVal protocols = call(methods, "protocols", "setProtocols").args()[0];
        assertEquals(Set.of("TLSv1.3"), protocols.consts());
        assertEquals(AVal.Completeness.EXACT, protocols.completeness());
    }

    private static final String SELECTION = """
            package org.acme;

            import java.security.KeyFactory;
            import java.security.Signature;

            public class Select {
                private static final String[] TABLE = {"RSA", "EC"};

                private static String map(String jws) {
                    switch (jws) {
                        case "RS256":
                            return "SHA256withRSA";
                        case "RS384":
                            return "SHA384withRSA";
                        default:
                            throw new IllegalArgumentException(jws);
                    }
                }

                void viaHelper(String jws) throws Exception {
                    Signature.getInstance(map(jws));
                }

                void viaConstant() throws Exception {
                    Signature.getInstance(map("RS256"));
                }

                void inline(boolean pss) throws Exception {
                    Signature.getInstance(pss ? "RSASSA-PSS" : "SHA256withRSA");
                }

                Signature guarded(Object key) throws Exception {
                    if (key == null) {
                        return null;
                    }
                    return Signature.getInstance("SHA256withRSA");
                }

                void checked(String provider) throws Exception {
                    if (provider == null) {
                        throw new IllegalArgumentException();
                    }
                    Signature.getInstance("SHA256withRSA", provider);
                }

                void lookup(int i) throws Exception {
                    KeyFactory.getInstance(TABLE[i]);
                }
            }
            """;

    /**
     * A parameter selects constants that differ between the sides of a branch on it, what a helper
     * returns as selected by the argument passed for it, and an element at an index computed from
     * it; a check deciding only whether code runs selects nothing.
     */
    @Test
    void parametersSelectConstants() throws Exception {
        final List<Analyzer.MethodResult> methods = analyze("org/acme/Select.java", SELECTION);
        assertSelected(methods, "viaHelper", Set.of("SHA256withRSA", "SHA384withRSA"), 1);
        assertSelected(methods, "viaConstant", Set.of("SHA256withRSA", "SHA384withRSA"), 0);
        assertSelected(methods, "inline", Set.of("RSASSA-PSS", "SHA256withRSA"), 1);
        assertSelected(methods, "guarded", Set.of("SHA256withRSA"), 0);
        assertSelected(methods, "checked", Set.of("SHA256withRSA"), 0);
        assertSelected(methods, "lookup", Set.of("RSA", "EC"), 1);
    }

    private static void assertSelected(List<Analyzer.MethodResult> methods, String caller, Set<Object> consts, long selectors) {
        final AVal v = call(methods, caller, "getInstance").args()[0];
        assertEquals(consts, v.consts(), caller);
        assertEquals(selectors, v.selectors(), caller + " " + v);
    }

    private static void assertElement(List<Analyzer.MethodResult> methods, String caller, Set<Object> consts,
            AVal.Completeness completeness) {
        final AVal v = call(methods, caller, "getInstance").args()[0];
        assertEquals(consts, v.consts(), caller);
        assertEquals(completeness, v.completeness(), caller);
    }

    private static Set<Object> arg(List<Analyzer.MethodResult> methods, String caller, String callee) {
        return call(methods, caller, callee).args()[0].consts();
    }

    private static CallSite call(List<Analyzer.MethodResult> methods, String caller, String callee) {
        final Analyzer.MethodResult m = methods.stream().filter(r -> r.method().contains("." + caller + "("))
                .findFirst().orElseThrow();
        return m.calls().stream().filter(c -> c.name().equals(callee)).findFirst().orElseThrow();
    }

    private List<Analyzer.MethodResult> analyze(String path, String source) throws Exception {
        final Path src = tmp.resolve("src").resolve(path);
        Files.createDirectories(src.getParent());
        Files.writeString(src, source);
        final Path classes = tmp.resolve("classes");
        Files.createDirectories(classes);
        assertEquals(0,
                ToolProvider.getSystemJavaCompiler().run(null, null, null, "-g", "-d", classes.toString(), src.toString()));
        final Analyzer analyzer = new Analyzer();
        analyzer.addClasses(classes);
        return analyzer.analyze();
    }
}
