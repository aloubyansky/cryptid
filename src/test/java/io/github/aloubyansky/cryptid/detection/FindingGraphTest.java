package io.github.aloubyansky.cryptid.detection;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Collectors;

import javax.tools.ToolProvider;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.aloubyansky.cryptid.bytecode.Analyzer;
import io.github.aloubyansky.cryptid.bytecode.Flow;
import io.github.aloubyansky.cryptid.bytecode.MethodSource;
import io.github.aloubyansky.cryptid.program.Types;
import io.github.aloubyansky.cryptid.spec.CryptoApiMatcher;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs;

/**
 * Checks findings as graphs of crypto objects. A finding is written as its objects, each with its
 * number in the order reached, its kind, its events ({@code line:method[values by argument]}) and
 * its links ({@code kind line->numbers}).
 */
class FindingGraphTest {

    @TempDir
    Path tmp;

    /** One factory making both keys: each is an object, made at its own call. */
    @Test
    void aFactoryMakesBothKeys() throws Exception {
        assertEquals(List.of("""
                0 FACTORY 4:getInstance{0=[EC]} MAKES 5->1 MAKES 6->2
                1 KEY 5:generatePublic{}
                2 KEY 6:generatePrivate{}"""), findings("""
                KeyFactory kf = KeyFactory.getInstance("EC");
                PublicKey p = kf.generatePublic(new X509EncodedKeySpec(x));
                PrivateKey q = kf.generatePrivate(new PKCS8EncodedKeySpec(x));
                """));
    }

    /** A factory of an algorithm chosen at runtime still makes its key. */
    @Test
    void aFactoryOfAnUnknownAlgorithmMakesItsKey() throws Exception {
        assertEquals(List.of("""
                0 FACTORY 4:getInstance{0=[cryptid:unknown]} MAKES 5->1
                1 KEY 5:generatePublic{}"""), findings("""
                KeyFactory kf = KeyFactory.getInstance(System.getProperty("algorithm"));
                PublicKey p = kf.generatePublic(null);
                """));
    }

    /** Two inits are two uses, each with its mode and its key. */
    @Test
    void aCipherUsesTwoKeys() throws Exception {
        assertEquals("""
                0 ALGORITHM 4:getInstance{0=[AES/GCM/NoPadding]} 5:init{0=[1]} 6:init{0=[2]} USES 5->1 USES 6->2
                1 KEY 5:<init>{1=[AES]}
                2 KEY 6:<init>{1=[AES]}""", findings("""
                Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                c.init(1, new SecretKeySpec(x, "AES"));
                c.init(2, new SecretKeySpec(y, "AES"));
                """).get(0));
    }

    /** One key given to two inits is one object. */
    @Test
    void aKeyUsedTwiceIsOneObject() throws Exception {
        assertEquals("""
                0 ALGORITHM 5:getInstance{0=[AES/GCM/NoPadding]} 6:init{0=[1]} 7:init{0=[2]} USES 6->1 USES 7->1
                1 KEY 4:<init>{1=[AES]}""", findings("""
                SecretKeySpec k = new SecretKeySpec(x, "AES");
                Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                c.init(1, k);
                c.init(2, k);
                """).get(1));
    }

    /** Values and objects a call may have are alternatives in one finding, not a finding for each combination. */
    @Test
    void choicesAreAlternatives() throws Exception {
        final List<String> findings = findings("""
                Cipher c = Cipher.getInstance(b ? "AES/GCM/NoPadding" : "AES/CBC/PKCS5Padding");
                SecretKeySpec k = b ? new SecretKeySpec(x, "AES") : new SecretKeySpec(y, "DES");
                c.init(1, k);
                """);
        assertEquals("""
                0 ALGORITHM 4:getInstance{0=[AES/CBC/PKCS5Padding, AES/GCM/NoPadding]} 6:init{0=[1]} USES 6->1|2
                1 KEY 5:<init>{1=[AES]}
                2 KEY 5:<init>{1=[DES]}""", findings.get(0));
        assertEquals(3, findings.size(), "the cipher's and each key's");
    }

    /**
     * A generator's key is an object of its own; what the generator was given, e.g. the key's size, stays
     * the generator's, which is in the cipher's finding too.
     */
    @Test
    void aGeneratorsKeyIsGivenToACipher() throws Exception {
        final List<String> findings = findings("""
                KeyGenerator g = KeyGenerator.getInstance("AES");
                size(g);
                SecretKey k = g.generateKey();
                Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                c.init(1, k, new GCMParameterSpec(128, x));
                """);
        assertEquals("""
                0 FACTORY 4:getInstance{0=[AES]} 14:init{0=[256]} MAKES 6->1
                1 KEY 6:generateKey{}""", findings.get(0));
        assertEquals("""
                0 ALGORITHM 7:getInstance{0=[AES/GCM/NoPadding]} 8:init{0=[1]} USES 8->1 DESCRIBED_BY 8->3
                1 KEY 6:generateKey{}
                2 FACTORY 4:getInstance{0=[AES]} 14:init{0=[256]} MAKES 6->1
                3 PARAMETERS 8:<init>{0=[128]} USES 8->4
                4 MATERIAL initialization-vector""", findings.get(1));
    }

    /** Of what a factory makes, a finding has only what it reaches: here the first key, not the second. */
    @Test
    void aMakerWithoutItsOtherProducts() throws Exception {
        assertEquals("""
                0 ALGORITHM 5:getInstance{0=[RSA]} 6:init{0=[1]} USES 6->1
                1 KEY 6:generatePublic{}
                2 FACTORY 4:getInstance{0=[RSA]} MAKES 6->1""", findings("""
                KeyFactory kf = KeyFactory.getInstance("RSA");
                Cipher c = Cipher.getInstance("RSA");
                c.init(1, kf.generatePublic(null));
                kf.generatePrivate(null);
                """).get(1));
    }

    /** A key pair generator comes with its two keys. */
    @Test
    void aKeyPairGeneratorMakesTwoKeys() throws Exception {
        assertEquals(List.of("""
                0 FACTORY 4:getInstance{0=[RSA]} 5:initialize{0=[3072]} MAKES 4->1 MAKES 4->2
                1 KEY public-key
                2 KEY private-key"""), findings("""
                KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
                g.initialize(3072);
                g.generateKeyPair();
                """));
    }

    /** An object a helper makes is followed to where the helper creates it. */
    @Test
    void anObjectAHelperMakes() throws Exception {
        assertEquals("""
                0 ALGORITHM 4:getInstance{0=[AES/GCM/NoPadding]} 5:init{0=[1]} USES 5->1
                1 KEY 15:<init>{1=[AES]}""", findings("""
                Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                c.init(1, key(x));
                """).get(0));
    }

    /** A constructor calling another creates nothing by itself, but says what the object is. */
    @Test
    void aSubclassOfAKeyIsReportedAtItsConstructor() throws Exception {
        assertEquals(List.of("0 KEY 16:<init>{1=[DES]}"), findings("", 16));
    }

    /** An object no specified API creates is known by the calls on it, also in a helper it's passed to. */
    @Test
    void anObjectConfiguredInAHelper() throws Exception {
        assertEquals(List.of("""
                0 PROTOCOL 5:setSSLParameters{} DESCRIBED_BY 5->1
                1 null 17:setProtocols{0=[TLSv1.3]}"""), findings("""
                SSLParameters p = new SSLParameters(); protocols(p);
                ((SSLServerSocket) null).setSSLParameters(p);
                """));
    }

    private List<String> findings(String body) throws Exception {
        return findings(body, 0);
    }

    /** The findings of a method's body, which starts at line 4, or those at a line after it. */
    private List<String> findings(String body, int line) throws Exception {
        final String padded = body + "\n".repeat((int) (9 - body.lines().count()));
        final Path src = tmp.resolve("A.java");
        Files.writeString(src,
                "import java.security.*; import java.security.spec.*; import javax.crypto.*; import javax.net.ssl.*;\n"
                        + "import javax.crypto.spec.*; public class A {\n"
                        + "public void run(byte[] x, byte[] y, String name, boolean b) throws Exception {\n" + padded + "}\n"
                        + "static void size(KeyGenerator g) { g.init(256); }\n"
                        + "static SecretKeySpec key(byte[] x) { return new SecretKeySpec(x, \"AES\"); }\n"
                        + "static class K extends SecretKeySpec { K(byte[] x) { super(x, \"DES\"); } }\n"
                        + "static void protocols(SSLParameters p) { p.setProtocols(new String[] {\"TLSv1.3\"}); }\n}\n");
        final Path classes = Files.createDirectories(tmp.resolve("classes"));
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-g", "-d", classes.toString(),
                src.toString()));
        final Analyzer analyzer = new Analyzer();
        analyzer.addClasses(classes);
        final Types types = new Types(getClass().getClassLoader());
        final CryptoDetector detector = new CryptoDetector(new CryptoApiMatcher(CryptoApiSpecs.load()), types, null,
                Flow.of(null));
        return detector.graphs(MethodSource.of(analyzer.analyze(), types)).stream()
                .filter(f -> line == 0 ? f.rootObject().events().get(0).at().line() < 13
                        : f.rootObject().events().get(0).at().line() == line)
                .map(FindingGraphTest::render).toList();
    }

    private static String render(FindingGraph f) {
        final List<ObjectId> ids = new ArrayList<>(f.objects().keySet());
        final List<String> lines = new ArrayList<>();
        for (CryptoObject o : f.objects().values()) {
            final StringBuilder sb = new StringBuilder().append(ids.indexOf(o.id())).append(' ').append(o.kind());
            if (o.type() != null) {
                sb.append(' ').append(o.type());
            }
            for (CryptoEvent e : o.events()) {
                sb.append(' ').append(e.at().line()).append(':').append(e.at().methodName()).append(values(e));
            }
            for (CryptoObject.Link l : o.links()) {
                sb.append(' ').append(l.kind()).append(' ').append(l.at().line()).append("->")
                        .append(l.to().stream().map(t -> "" + ids.indexOf(t)).collect(Collectors.joining("|")));
            }
            lines.add(sb.toString());
        }
        return String.join("\n", lines);
    }

    private static Map<Integer, List<String>> values(CryptoEvent e) {
        final Map<Integer, List<String>> result = new TreeMap<>();
        e.values().forEach((k, v) -> result.put(k, v.stream().map(x -> x.constant().toString()).sorted().toList()));
        return result;
    }
}
