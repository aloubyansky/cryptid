package io.github.aloubyansky.cryptid.detection;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Function;
import java.util.stream.Collectors;

import javax.tools.ToolProvider;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.aloubyansky.cryptid.bytecode.Analyzer;
import io.github.aloubyansky.cryptid.bytecode.Call;
import io.github.aloubyansky.cryptid.bytecode.CallIndex;
import io.github.aloubyansky.cryptid.bytecode.Flow;
import io.github.aloubyansky.cryptid.bytecode.JarMethods;
import io.github.aloubyansky.cryptid.bytecode.MethodResult;
import io.github.aloubyansky.cryptid.bytecode.MethodSource;
import io.github.aloubyansky.cryptid.program.ClassInfo;
import io.github.aloubyansky.cryptid.program.Types;
import io.github.aloubyansky.cryptid.spec.CryptoApiMatcher;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs;

/**
 * Checks findings as graphs of crypto objects. A finding is written as its objects, each with its
 * number in the order reached, its kind, its events ({@code line:method[values by argument]}) and
 * its links ({@code kind line->numbers}).
 */
class FindingTest {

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

    /**
     * A name passed on through a helper keeps to the calls it came by: another caller's object, made by
     * the same helper, isn't this caller's.
     */
    @Test
    void aNamePassedThroughHelpersKeepsToItsCaller() throws Exception {
        final List<String> findings = withCallers("""
                static Cipher cipher(String name) throws Exception { return Cipher.getInstance(name); }
                static Cipher through(String name) throws Exception { return cipher(name); }
                static void one(Key k) throws Exception { through("AES").init(1, k); }
                static void two(Key k, byte[] iv) throws Exception {
                    cipher("DES").init(2, k, new IvParameterSpec(iv)); }
                """);
        assertEquals(List.of("""
                0 ALGORITHM 3:getInstance{0=[AES]} 5:init{0=[1]}""", """
                0 ALGORITHM 3:getInstance{0=[DES]} 7:init{0=[2]} USES 7->1
                1 MATERIAL 7:<init>{}"""),
                findings.stream().filter(f -> f.contains("getInstance")).sorted().toList());
    }

    /**
     * Also where the methods between aren't the source's, having no crypto call to detect on: as the
     * constructor of Jenkins' {@code UsageStatistics.CombinedCipherOutputStream} calling another.
     */
    @Test
    void aNamePassedThroughAMethodNotDetectedOnKeepsToItsCaller() throws Exception {
        final List<String> findings = withCallers("""
                static Cipher cipher(String name) throws Exception { return Cipher.getInstance(name); }
                static void one(Key k) throws Exception { outer("AES", k); }
                static void outer(String name, Key k) throws Exception { inner(name, k); }
                static void inner(String name, Key k) throws Exception { cipher(name).init(1, k); }
                static void two(Key k, byte[] iv) throws Exception {
                    cipher("DES").init(2, k, new IvParameterSpec(iv)); }
                static void three() throws Exception { four("RC2"); }
                static void four(String name) throws Exception { cipher(name); }
                """, Set.of("one", "outer", "three", "four"));
        assertEquals(List.of("""
                0 ALGORITHM 3:getInstance{0=[AES]} 6:init{0=[1]}""", """
                0 ALGORITHM 3:getInstance{0=[DES]} 8:init{0=[2]} USES 8->1
                1 MATERIAL 8:<init>{}""", """
                0 ALGORITHM 3:getInstance{0=[RC2]}"""),
                findings.stream().filter(f -> f.contains("getInstance")).sorted().toList());
    }

    /** The object is followed back out through such a method too, to its caller only. */
    @Test
    void anObjectReturnedThroughAMethodNotDetectedOnReachesItsCaller() throws Exception {
        final List<String> findings = withCallers("""
                static Cipher cipher(String name) throws Exception { return Cipher.getInstance(name); }
                static Cipher through(String name) throws Exception { return cipher(name); }
                static void one(Key k) throws Exception { through("AES").init(1, k); }
                static void two(Key k) throws Exception { through("DES").init(2, k); }
                """, Set.of("through"));
        assertEquals(List.of("""
                0 ALGORITHM 3:getInstance{0=[AES]} 5:init{0=[1]}""", """
                0 ALGORITHM 3:getInstance{0=[DES]} 6:init{0=[2]}"""),
                findings.stream().filter(f -> f.contains("getInstance")).sorted().toList());
    }

    /**
     * A name kept in a field didn't come down through the constructor storing it, which has returned:
     * its chain isn't known, and the object is followed to all callers.
     */
    @Test
    void aNameKeptInAFieldDoesNotComeThroughTheConstructor() throws Exception {
        final List<String> findings = withCallers("""
                static class Named {
                    final String name;
                    Named(String name) { this.name = name; }
                    Cipher cipher() throws Exception { return Cipher.getInstance(name); } }
                static void one(Key k) throws Exception { new Named("AES").cipher().init(1, k); }
                """);
        assertEquals(List.of("""
                0 ALGORITHM 6:getInstance{0=[AES]} 7:init{0=[1]}"""),
                findings.stream().filter(f -> f.contains("getInstance")).sorted().toList());
    }

    /** And handed over in an object, as xmlsec's {@code JCEMapper.Algorithm}. */
    @Test
    void aNameHandedOverInAnObjectDoesNotComeThroughItsConstructor() throws Exception {
        final List<String> findings = withCallers("""
                static class Named { final String name; Named(String name) { this.name = name; } }
                static Cipher cipher(Named n) throws Exception { return Cipher.getInstance(n.name); }
                static void one(Key k, Named n) throws Exception { cipher(n).init(1, k); }
                static Named named() { return new Named("AES"); }
                """);
        assertEquals(List.of("""
                0 ALGORITHM 4:getInstance{0=[AES]} 5:init{0=[1]}"""),
                findings.stream().filter(f -> f.contains("getInstance")).sorted().toList());
    }

    /** Of two ways a name comes down, the first is followed: one finding, with what's called on the object there. */
    @Test
    void ofTwoWaysDownTheFirstIsFollowed() throws Exception {
        final List<String> findings = withCallers("""
                static Cipher cipher(String name) throws Exception { return Cipher.getInstance(name); }
                static void either(String name, Key k, boolean e) throws Exception {
                    if (e) { cipher(name).init(1, k); }
                    else { cipher(name).init(2, k); } }
                static void one(Key k, boolean e) throws Exception { either("AES", k, e); }
                """);
        assertEquals(List.of("""
                0 ALGORITHM 3:getInstance{0=[AES]} 5:init{0=[1]}"""),
                findings.stream().filter(f -> f.contains("getInstance")).sorted().toList());
    }

    /** And where the helper is called through its interface, as Bouncy Castle's {@code JcaJceHelper}. */
    @Test
    void aNamePassedThroughAnInterfaceKeepsToItsCaller() throws Exception {
        final List<String> findings = withCallers("""
                interface Helper { Cipher cipher(String name) throws Exception; }
                static class Default implements Helper {
                    public Cipher cipher(String name) throws Exception { return Cipher.getInstance(name); } }
                static void one(Helper h, Key k) throws Exception { h.cipher("AES").init(1, k); }
                static void two(Helper h, Key k, byte[] iv) throws Exception {
                    h.cipher("DES").init(2, k, new IvParameterSpec(iv)); }
                """, Set.of());
        assertEquals(List.of("""
                0 ALGORITHM 5:getInstance{0=[AES]} 6:init{0=[1]}""", """
                0 ALGORITHM 5:getInstance{0=[DES]} 8:init{0=[2]} USES 8->1
                1 MATERIAL 8:<init>{}"""),
                findings.stream().filter(f -> f.contains("getInstance")).sorted().toList());
    }

    /** A value another call on the way passes goes with the name: not what another caller passes there. */
    @Test
    void aSizePassedOnTheWayKeepsToItsCaller() throws Exception {
        final List<String> findings = withCallers("""
                static KeyGenerator make(String name, int size) throws Exception {
                    KeyGenerator g = KeyGenerator.getInstance(name); g.init(size); return g; }
                static KeyGenerator small(String name) throws Exception { return make(name, 128); }
                static KeyGenerator large(String name) throws Exception { return make(name, 256); }
                static void one() throws Exception { small("AES"); }
                static void two() throws Exception { large("Blowfish"); }
                """);
        assertEquals(List.of("0 FACTORY 4:getInstance{0=[AES]} 4:init{0=[128]}",
                "0 FACTORY 4:getInstance{0=[Blowfish]} 4:init{0=[256]}"), findings.stream().sorted().toList());
    }

    /** The rows a caller may pass from a table are alternatives of one finding, with that caller's key; D17. */
    @Test
    void rowsOfATableAreAlternatives() throws Exception {
        final List<String> findings = withCallers("""
                record Row(String name) {} static final java.util.Map<String, Row> ROWS = new java.util.HashMap<>();
                static { ROWS.put("a", new Row("AES")); ROWS.put("d", new Row("DES")); }
                static Cipher cipher(String name) throws Exception { return Cipher.getInstance(name); }
                static void one(Key k) throws Exception { cipher(ROWS.get(System.getProperty("n")).name).init(1, k); }
                static void two(Key k) throws Exception { cipher("RC2").init(2, k); }
                """);
        assertEquals(List.of("0 ALGORITHM 5:getInstance{0=[AES, DES]} 6:init{0=[1]}",
                "0 ALGORITHM 5:getInstance{0=[RC2]} 7:init{0=[2]}"), findings.stream().sorted().toList());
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
        return Findings.of(detector, MethodSource.of(analyzer.analyze(), types)).stream()
                .filter(f -> line == 0 ? f.objects().get(f.root()).events().get(0).at().line() < 13
                        : f.objects().get(f.root()).events().get(0).at().line() == line)
                .map(FindingTest::render).toList();
    }

    /** The findings of a class's members, which start at line 3, with the values callers pass. */
    private List<String> withCallers(String members) throws Exception {
        return withCallers(members, Set.of());
    }

    /** @param others the methods only the index of callers has, not those detected on */
    private List<String> withCallers(String members, Set<String> others) throws Exception {
        final Path src = tmp.resolve("B.java");
        Files.writeString(src, "import java.security.*; import javax.crypto.*; import javax.crypto.spec.*;\n"
                + "public class B {\n" + members + "}\n");
        final Path classes = Files.createDirectories(tmp.resolve("classes-b"));
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-g", "-d", classes.toString(),
                src.toString()));
        final Analyzer analyzer = new Analyzer();
        analyzer.addClasses(classes);
        final Map<String, ClassInfo> infos = analyzer.classInfos();
        final CallIndex callers = new CallIndex(infos.keySet());
        callers.addClasses(infos);
        final List<MethodResult> methods = callers.addOnly(analyzer);
        final List<MethodResult> own = methods.stream()
                .filter(m -> !others.contains(m.method().substring(m.method().indexOf('.') + 1, m.method().indexOf('('))))
                .toList();
        final Function<String, List<Call>> reaching = method -> methods.stream()
                .flatMap(m -> m.calls().stream()
                        // Default's methods through its interface, as the run's index finds them
                        .filter(c -> method.equals(c.owner() + "." + c.name() + c.descriptor())
                                || method.equals("B$Default." + c.name() + c.descriptor()))
                        .map(c -> new Call(m, c, null, "b/")))
                .toList();
        final Types types = new Types(getClass().getClassLoader());
        return Findings.of(new CryptoDetector(new CryptoApiMatcher(CryptoApiSpecs.load()), types, null, Flow.of(callers)),
                new JarMethods(own, own.stream().map(MethodResult::method).collect(Collectors.toSet()), types, "b",
                        m -> null, reaching, () -> false, a -> types))
                .stream().map(FindingTest::render)
                .toList();
    }

    private static String render(Finding f) {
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
