package io.github.aloubyansky.cryptid.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Collectors;

import javax.tools.ToolProvider;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.aloubyansky.cryptid.CryptoAssetProperties;
import io.github.aloubyansky.cryptid.Limit;
import io.github.aloubyansky.cryptid.bytecode.Analyzer;
import io.github.aloubyansky.cryptid.bytecode.Flow;
import io.github.aloubyansky.cryptid.bytecode.MethodSource;
import io.github.aloubyansky.cryptid.detection.CryptoDetector;
import io.github.aloubyansky.cryptid.detection.Finding;
import io.github.aloubyansky.cryptid.detection.Findings;
import io.github.aloubyansky.cryptid.program.Types;
import io.github.aloubyansky.cryptid.spec.CryptoApiMatcher;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs;
import io.github.aloubyansky.cryptid.spec.RegistryNames;

/**
 * Checks what assets a finding's objects state. An asset is written as its name, size, functions,
 * what it's for, the lines it's at and what it depends on, e.g. {@code AES-GCM [ENCRYPT] @4 -> secret-key}.
 */
class StatedAssetsTest {

    private static CryptoApiSpecs specs;
    private static AlgorithmCatalog catalog;

    @TempDir
    Path tmp;

    @BeforeAll
    static void load() throws Exception {
        specs = CryptoApiSpecs.load();
        catalog = new TranslatedAlgorithms(new CryptoAssetModeler(), RegistryNames.NONE);
    }

    /** Both, where their algorithm is chosen (D19); detection by trees reported the private key only. */
    @Test
    void oneFactoryBothKeys() throws Exception {
        assertEquals("""
                EC @4
                public-key for EC @4
                private-key for EC @4""", first("""
                KeyFactory kf = KeyFactory.getInstance("EC");
                PublicKey p = kf.generatePublic(new X509EncodedKeySpec(x));
                PrivateKey q = kf.generatePrivate(new PKCS8EncodedKeySpec(x));
                """));
    }

    /** Detection by trees lost the key. */
    @Test
    void aKeyOfAnAlgorithmChosenAtRuntime() throws Exception {
        assertEquals("""
                unknown @4
                public-key for unknown @4""", first("""
                KeyFactory kf = KeyFactory.getInstance(System.getProperty("algorithm"));
                PublicKey p = kf.generatePublic(null);
                """));
    }

    /** A key is for the algorithm it names, whatever cipher uses it (D13), and naming it generates none. */
    @Test
    void oneCipherTwoKeys() throws Exception {
        assertEquals("""
                AES-GCM [DECRYPT, ENCRYPT] @4 -> secret-key for AES
                AES @5,6
                secret-key for AES @5,6""", first("""
                Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                c.init(1, new SecretKeySpec(x, "AES"));
                c.init(2, new SecretKeySpec(y, "AES"));
                """));
    }

    /** A generator's size is its key's, its algorithm's and that of the cipher using the key. */
    @Test
    void aKeysSizeReachesTheCipher() throws Exception {
        assertEquals("""
                AES-256-GCM [ENCRYPT] @7 -> iv for AES-256-GCM, secret-key 256 for AES-256
                AES-256 [KEYGEN] @4
                secret-key 256 for AES-256 @4
                iv for AES-256-GCM @8""", of("AES-256-GCM", """
                KeyGenerator g = KeyGenerator.getInstance("AES");
                g.init(256);
                SecretKey k = g.generateKey();
                Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                c.init(1, k, new GCMParameterSpec(128, x));
                """));
    }

    /** A key store is material of its format, which is all the code chooses of it; types ignore case. */
    @Test
    void aKeyStoreOfAFormat() throws Exception {
        assertEquals("key-store PKCS12 @4", first("""
                KeyStore ks = KeyStore.getInstance("pkcs12");
                ks.load(null, null);
                """));
    }

    /** Each format is a store of its own, where it's chosen. */
    @Test
    void aKeyStoreOfOneOfTwoFormats() throws Exception {
        assertEquals("""
                key-store JKS @4
                key-store PKCS12 @4""", sorted(first("""
                KeyStore ks = KeyStore.getInstance(b ? "PKCS12" : "JKS", "SUN");
                """)));
    }

    /** The JDK's configuration says the format, or the file itself. */
    @Test
    void aKeyStoreOfAFormatTheCodeDoesntSay() throws Exception {
        final List<StatedAssets> stated = state("""
                KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
                KeyStore of = KeyStore.getInstance(new java.io.File("a"), new char[0]);
                """);
        assertEquals("key-store @4", render(stated.get(0)));
        assertEquals("key-store @5", render(stated.get(1)));
    }

    /** The certificate says which algorithm it's signed with. */
    @Test
    void aCertificateVerified() throws Exception {
        for (String call : List.of("((java.security.cert.X509Certificate) null).verify(null);",
                "((java.security.cert.Certificate) null).verify(null, \"BC\");",
                "((java.security.cert.X509CRL) null).verify(null);",
                "java.security.cert.CertPathValidator.getInstance(\"PKIX\").validate(null, null);",
                "java.security.cert.CertPathBuilder.getInstance(\"PKIX\").build(null);")) {
            assertEquals("unknown [VERIFY] @4", first(call), call);
        }
    }

    /** A certificate passing the call on to another is no use of its own: the use is its caller's. */
    @Test
    void aCertificateVerifiedByAWrapper() throws Exception {
        final List<StatedAssets> stated = state("""
                new Lazy().verify(null);
                }
                static abstract class Base extends java.security.cert.Certificate { Base() { super("X.509"); } }
                static class Lazy extends Base { java.security.cert.Certificate c;
                public void verify(PublicKey k) { try { c.verify(k); } catch (Exception e) { } }
                public void verify(PublicKey k, String p) { try { c.verify(k); } catch (Exception e) { } }
                public PublicKey getPublicKey() { return null; } public byte[] getEncoded() { return null; }
                public String toString() { return ""; }
                """);
        assertEquals(List.of("unknown [VERIFY] @4"), stated.stream().map(StatedAssetsTest::render).toList());
    }

    /** Each alternative is an asset, in one finding. */
    @Test
    void alternativesAreAssetsEach() throws Exception {
        assertEquals("""
                AES-CBC-PKCS5 [ENCRYPT] @4 -> secret-key for AES, secret-key for DES-56
                AES-GCM [ENCRYPT] @4 -> secret-key for AES, secret-key for DES-56
                AES @5
                secret-key for AES @5
                DES-56 @5
                secret-key for DES-56 @5""", sorted(first("""
                Cipher c = Cipher.getInstance(b ? "AES/GCM/NoPadding" : "AES/CBC/PKCS5Padding");
                SecretKeySpec k = b ? new SecretKeySpec(x, "AES") : new SecretKeySpec(y, "DES");
                c.init(1, k);
                """)));
    }

    @Test
    void aKeyPairOfACurve() throws Exception {
        assertEquals("""
                EC-secp384r1 [KEYGEN] @4
                public-key for EC-secp384r1 @4
                private-key for EC-secp384r1 @4""", first("""
                KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
                g.initialize(new ECGenParameterSpec("secp384r1"));
                g.generateKeyPair();
                """));
    }

    /** The signature's digest is an asset of its own; signing is what the code does with it. */
    @Test
    void aSignatureAndItsDigest() throws Exception {
        assertEquals("""
                RSA-PKCS1-1.5-SHA-256 [SIGN] @4 -> SHA-256
                SHA-256 [DIGEST] @4""", first("""
                Signature s = Signature.getInstance("SHA256withRSA");
                s.sign();
                """));
    }

    /** A name its API rejects is dropped where another fits, and said (D14). */
    @Test
    void aMisfitIsDroppedAndSaid() throws Exception {
        final List<StatedAssets> stated = state("""
                Signature s = Signature.getInstance(b ? "HmacSHA256" : "SHA256withRSA");
                """);
        assertEquals("RSA-PKCS1-1.5-SHA-256 @4 -> SHA-256",
                render(stated.get(0)).lines().findFirst().get());
        assertEquals(List.of("HmacSHA256"), stated.get(0).rejected().stream().map(StatedAssets.Rejected::name).toList());
    }

    /** Where no name fits, the call is still reported, with why. */
    @Test
    void onlyMisfitsAreUnknown() throws Exception {
        final StatedAssets stated = state("""
                Signature s = Signature.getInstance("HmacSHA256");
                """).get(0);
        assertEquals("unknown @4", render(stated));
        assertEquals(List.of("rejected by java.security.Signature#getInstance(java.lang.String): HmacSHA256"),
                stated.assets().get(0).places().iterator().next().at().marks().causes());
    }

    /** Detection by trees gave a TLS without suites when two were enabled. */
    @Test
    void aProtocolListsItsSuites() throws Exception {
        final StatedAssets stated = state("""
                SSLServerSocket s = null;
                s.setEnabledCipherSuites(new String[] {"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"});
                """).get(0);
        final StatedAssets.Asset tls = stated.assets().stream().filter(a -> a.content().name().equals("TLS")).findFirst().get();
        assertEquals("{TLS_AES_128_GCM_SHA256=[AES-128-GCM, SHA-256], TLS_AES_256_GCM_SHA384=[AES-256-GCM, SHA-384]}",
                tls.suites().stream().collect(Collectors.toMap(StatedAssets.Suite::name, StatedAssets.Suite::algorithms,
                        (p, q) -> p, TreeMap::new)).toString());
    }

    @Test
    void protocolVersions() throws Exception {
        assertEquals("TLS 1.3 @4", first("SSLContext c = SSLContext.getInstance(\"TLSv1.3\");\n"));
        assertEquals("TLS 1.0 @4", first("SSLContext c = SSLContext.getInstance(\"TLSv1\");\n"));
        assertEquals("DTLS 1.2 @4", first("SSLContext c = SSLContext.getInstance(\"DTLSv1.2\");\n"));
        assertEquals("TLS @4", first("SSLContext c = SSLContext.getInstance(\"TLS\");\n"));
    }

    /** A mode, its engine and its padding are one algorithm; a key naming none is for what uses it. */
    @Test
    void anAlgorithmBuiltFromParts() throws Exception {
        assertEquals("""
                AES-256-CBC-PKCS7 [ENCRYPT] @4 -> iv for AES-256-CBC-PKCS7, secret-key 256 for AES-256-CBC-PKCS7
                secret-key 256 for AES-256-CBC-PKCS7 @5
                iv for AES-256-CBC-PKCS7 @5""", of("AES-256-CBC-PKCS7", """
                var c = new PaddedBufferedBlockCipher(new CBCBlockCipher(new AESEngine()), new PKCS7Padding());
                c.init(true, new ParametersWithIV(new KeyParameter(x, 0, 32), y));
                """));
    }

    /** The size asked for is the derived key's. */
    @Test
    void aKeyFromAPassword() throws Exception {
        assertEquals("""
                PBKDF2-HMAC-SHA-256 [KEYDERIVE] @4 -> HMAC-SHA-256
                HMAC-SHA-256 [TAG] @4 -> SHA-256
                SHA-256 [DIGEST] @4
                secret-key 256 for PBKDF2-HMAC-SHA-256 @4""", first("""
                SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
                f.generateSecret(new PBEKeySpec("".toCharArray(), x, 1000, 256));
                """));
    }

    @Test
    void aSaltOfAKnownLength() throws Exception {
        final String pss = first("""
                Signature s = Signature.getInstance("RSASSA-PSS");
                s.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
                """);
        assertEquals(1, pss.lines().filter(l -> l.startsWith("salt 256 for ") && l.endsWith(" @5")).count(), pss);
    }

    /** The size of a key a cipher wraps isn't the cipher's. */
    @Test
    void aWrappedKeySaysNothingOfTheCipher() throws Exception {
        final String wrap = first("""
                Cipher c = Cipher.getInstance("AESWrap");
                c.init(3, new SecretKeySpec(x, 0, 16, "AES"));
                c.wrap(new SecretKeySpec(x, 0, 32, "AES"));
                """);
        assertEquals("AES-128", wrap.substring(0, 7), wrap);
    }

    /** The mask generation function is an asset of its own, with a digest of its own. */
    @Test
    void aPssSignaturesDigestAndMaskGenerationFunction() throws Exception {
        assertEquals("""
                RSA-PSS @4 -> MGF1, SHA-256, salt 256 for RSA-PSS
                MGF1 @5 -> SHA-512
                SHA-512 [DIGEST] @5
                SHA-256 [DIGEST] @5
                salt 256 for RSA-PSS @5""", of("RSA-PSS", """
                Signature s = Signature.getInstance("RSASSA-PSS");
                s.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA512, 32, 1));
                """));
    }

    /** PSS parameters say nothing of another signature the same code may make: its name has its digest. */
    @Test
    void pssParametersAreOfPssSignaturesOnly() throws Exception {
        final String code = """
                Signature s = Signature.getInstance(System.nanoTime() > 0 ? "SHA384withECDSA" : "%s");
                s.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
                """;
        final String ecdsa = first(code.formatted("RSASSA-PSS"));
        assertTrue(ecdsa.contains("ECDSA-SHA-384 @4") && !ecdsa.contains("ECDSA-SHA-256") && !ecdsa.contains("for ECDSA"),
                ecdsa);
        final String pss = first(code.formatted("SHA256withRSAandMGF1"));
        assertTrue(pss.contains("salt 256 for SHA256withRSAandMGF1"), pss);
    }

    /** Each call replaces what another set: they are alternatives, each with its own digest. */
    @Test
    void parametersSetInBranches() throws Exception {
        final String text = of("RSA-PSS", """
                Signature s = Signature.getInstance("RSASSA-PSS");
                if (System.nanoTime() > 0) {
                    s.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
                } else {
                    s.setParameter(new PSSParameterSpec("SHA-384", "MGF1", MGF1ParameterSpec.SHA384, 48, 1));
                }
                """);
        assertEquals("""
                RSA-PSS @4 -> MGF1, SHA-256, SHA-384, salt 256 for RSA-PSS, salt 384 for RSA-PSS
                MGF1 @6,8 -> SHA-256, SHA-384
                SHA-256 [DIGEST] @6
                SHA-384 [DIGEST] @8
                salt 256 for RSA-PSS @6
                salt 384 for RSA-PSS @8""", text);
    }

    /** Two specs match the call: the one for its own signature says it's a MAC, the one for any a digest. */
    @Test
    void theSpecOfTheSignatureIsPreferred() throws Exception {
        final StatedAssets stated = state("new org.bouncycastle.crypto.macs.KMAC(128, new byte[0]);").get(0);
        assertEquals(CryptoAssetProperties.Primitive.MAC,
                ((CryptoAssetProperties.Algorithm) stated.assets().get(0).content().properties()).primitive());
    }

    /** Several names and several sizes: which belong together isn't known, so no size is given (D18). */
    @Test
    void sizesOfSeveralNamesAreLeftOut() throws Exception {
        final StatedAssets stated = state(NAMES_AND_SIZES).get(0);
        assertEquals("""
                EC [KEYGEN] @4
                RSA [KEYGEN] @4
                public-key for EC @4
                public-key for RSA @4
                private-key for EC @4
                private-key for RSA @4""", render(stated));
        assertTrue(stated.unpaired());
    }

    /** Even one size may be meant for one of several names only, as the 1024 bytes xmlsec cuts a key to. */
    @Test
    void theSizeOfSeveralNamesIsLeftOut() throws Exception {
        final String text = state("SecretKeySpec k = new SecretKeySpec(x, 0, 1024, b ? \"AES\" : \"HmacSHA256\");").stream()
                .map(StatedAssetsTest::render).collect(Collectors.joining());
        assertTrue(text.contains("AES") && text.contains("HMAC-SHA-256") && !text.contains("8192"), text);
    }

    /** Names an API rejects don't count against the limit, nor is a name beyond it lost: a table's rows of all kinds. */
    @Test
    void theLimitLosesNoName() throws Exception {
        final List<String> others = List.of("MD5", "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512", "SHA3-224", "SHA3-256",
                "SHA3-384", "SHA3-512", "HmacMD5", "HmacSHA1", "HmacSHA224", "HmacSHA256", "HmacSHA384", "HmacSHA512");
        final StringBuilder names = new StringBuilder("\"RSASSA-PSS\"");
        for (int i = 0; i < others.size(); i++) {
            names.insert(0, "x[" + i + "] == 0 ? \"" + others.get(i) + "\" : ");
        }
        final StatedAssets stated = state("Signature s = Signature.getInstance(" + names + ");\n"
                + "s.setParameter(new PSSParameterSpec(b ? \"SHA-256\" : \"SHA-512\", \"MGF1\", MGF1ParameterSpec.SHA256, 32, 1));")
                .get(0);
        final String text = render(stated);
        assertTrue(text.contains("RSA-PSS") && !text.contains("unknown"), text);
        assertEquals(others.size(), stated.rejected().size());
    }

    /** Names may be of the engines a mode is built on, as in Bouncy Castle's OpenSSHPrivateKeyUtil. */
    @Test
    void sizesOfSeveralEnginesAreLeftOut() throws Exception {
        final String text = state("""
                var c = CBCBlockCipher.newInstance(b ? new AESEngine() : new DESedeEngine());
                c.init(true, new KeyParameter(x, 0, b ? 32 : 24));
                """).stream().map(StatedAssetsTest::render).filter(t -> t.contains("CBC")).findFirst().orElseThrow();
        assertTrue(text.contains("AES-CBC") && text.contains("DESede-CBC"), text);
        assertTrue(!text.contains("256") && !text.contains("192"), text);
    }

    /** A parameter set given to an engine says which algorithm it is. */
    @Test
    void aParameterSetNamesTheAlgorithm() throws Exception {
        assertEquals("Ascon-AEAD128", state("""
                new org.bouncycastle.crypto.engines.AsconEngine(AsconEngine.AsconParameters.ascon128);
                """).get(0).assets().get(0).content().name());
        assertEquals("Ascon", state("""
                new org.bouncycastle.crypto.engines.AsconEngine(b ? null : (AsconEngine.AsconParameters) (Object) x);
                """).get(0).assets().get(0).content().name(), "which one isn't known");
    }

    /** A key's parameter set is that of the algorithm working with it, which its own API doesn't say. */
    @Test
    void aKeysParameterSetIsItsUsers() throws Exception {
        final String kem = state("""
                var k = new org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters(
                    org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters.ml_kem_512, x);
                new org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor(k);
                """).stream().map(StatedAssetsTest::render).findFirst().orElseThrow();
        assertEquals("""
                ML-KEM-512 [DECAPSULATE] @6 -> private-key for ML-KEM-512
                ML-KEM-512 @4
                private-key for ML-KEM-512 @4""", kem);
        final String generator = state("""
                new org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator(null).generateEncapsulated(
                    new org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyParameters(false,
                    org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters.ml_kem_768));
                """).stream().map(StatedAssetsTest::render).findFirst().orElseThrow();
        assertTrue(generator.contains("ML-KEM-768 [ENCAPSULATE] @4") && generator.lines().noneMatch(l -> l.contains("ML-KEM ")),
                generator);
        final String signature = state("""
                var s = new org.bouncycastle.pqc.crypto.mldsa.HashMLDSASigner();
                s.init(true, new org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyParameters(true,
                    org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters.ml_dsa_44_with_sha512));
                """).stream().map(StatedAssetsTest::render).findFirst().orElseThrow();
        assertTrue(signature.contains("SHA-512-ML-DSA-44 [SIGN] @4 -> SHA-512, key for SHA-512-ML-DSA-44"), signature);
        assertTrue(signature.lines().noneMatch(l -> l.startsWith("ML-DSA ") || l.contains("ml_dsa")), signature);
    }

    /** What the code does; the branches tell which size is of which name. */
    @Test
    @Disabled("P1 in docs/roadmap.md: a size isn't paired with the name chosen with it")
    void sizesArePairedWithTheNamesChosenWithThem() throws Exception {
        final String text = first(NAMES_AND_SIZES);
        assertTrue(text.contains("RSA-2048") && text.contains("EC-256") && !text.contains("RSA-256"), text);
    }

    private static final String NAMES_AND_SIZES = """
            KeyPairGenerator g = KeyPairGenerator.getInstance(b ? "RSA" : "EC");
            g.initialize(b ? 2048 : 256);
            g.generateKeyPair();
            """;

    /** One name goes with every size. */
    @Test
    void sizesOfOneNameAreKept() throws Exception {
        final String text = first("""
                KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
                g.initialize(b ? 2048 : 4096);
                g.generateKeyPair();
                """);
        assertTrue(text.contains("RSA-2048 [KEYGEN]") && text.contains("RSA-4096 [KEYGEN]"), text);
    }

    @Test
    @Disabled("P4 in docs/roadmap.md: the analysis doesn't know an array's length")
    void aKeyOfAnArraysLength() throws Exception {
        assertTrue(first("SecretKeySpec k = new SecretKeySpec(new byte[32], \"AES\");").contains("secret-key 256"));
    }

    private String first(String body) throws Exception {
        return render(state(body).get(0));
    }

    /** The finding stating an algorithm first. */
    private String of(String name, String body) throws Exception {
        final List<String> all = new ArrayList<>();
        for (StatedAssets s : state(body)) {
            if (s.assets().get(0).content().name().equals(name)) {
                return render(s);
            }
            all.add(render(s));
        }
        throw new AssertionError("No finding of " + name + ": " + all);
    }

    /** Alternatives' order isn't the point: the cipher's first two lines sorted. */
    private static String sorted(String text) {
        final List<String> lines = new ArrayList<>(text.lines().toList());
        lines.subList(0, 2).sort(null);
        return String.join("\n", lines);
    }

    /** The assets of each finding of a method's body, which starts at line 4. */
    private List<StatedAssets> state(String body) throws Exception {
        final Path src = tmp.resolve("A.java");
        Files.writeString(src,
                "import java.security.*; import java.security.spec.*; import javax.crypto.*; import javax.net.ssl.*;\n"
                        + "import javax.crypto.spec.*; import org.bouncycastle.crypto.engines.*; import org.bouncycastle.crypto.modes.*;"
                        + " import org.bouncycastle.crypto.paddings.*; import org.bouncycastle.crypto.params.*; public class A {\n"
                        + "public void run(byte[] x, byte[] y, boolean b) throws Exception {\n" + body + "}\n}\n");
        final Path classes = Files.createDirectories(tmp.resolve("classes"));
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-g", "-d", classes.toString(),
                src.toString()));
        final Analyzer analyzer = new Analyzer();
        analyzer.addClasses(classes);
        final Types types = new Types(getClass().getClassLoader());
        types.addClasses(classes);
        final List<StatedAssets> result = new ArrayList<>();
        for (Finding f : Findings.of(new CryptoDetector(new CryptoApiMatcher(specs), types, null, Flow.of(null)),
                MethodSource.of(analyzer.analyze(), types))) {
            result.add(StatedAssets.of(f, catalog, Limit.ALTERNATIVES_PER_OBJECT.defaultValue()));
        }
        return result;
    }

    private static String render(StatedAssets stated) {
        return stated.assets().stream().map(StatedAssetsTest::render).collect(Collectors.joining("\n"));
    }

    private static String render(StatedAssets.Asset a) {
        final StringBuilder sb = new StringBuilder(text(a));
        if (a.content().properties() instanceof CryptoAssetProperties.Algorithm p && !p.functions().isEmpty()) {
            sb.append(' ').append(p.functions().stream().map(Enum::name).sorted().toList());
        } else if (a.content().properties() instanceof CryptoAssetProperties.Protocol p && p.version() != null) {
            sb.append(' ').append(p.version());
        }
        sb.append(" @").append(a.places().stream().map(p -> "" + p.at().line()).collect(Collectors.joining(",")));
        if (!a.dependsOn().isEmpty()) {
            sb.append(" -> ").append(String.join(", ",
                    new TreeSet<>(a.dependsOn().stream().map(StatedAssetsTest::text).toList())));
        }
        return sb.toString();
    }

    private static String text(StatedAssets.Asset a) {
        final StringBuilder sb = new StringBuilder(a.content().name());
        if (a.content().properties() instanceof CryptoAssetProperties.RelatedMaterial m && m.size() != null) {
            sb.append(' ').append(m.size());
        }
        if (a.content().properties() instanceof CryptoAssetProperties.RelatedMaterial m && m.format() != null) {
            sb.append(' ').append(m.format());
        }
        return a.algorithm() == null ? sb.toString() : sb.append(" for ").append(a.algorithm().content().name()).toString();
    }
}
