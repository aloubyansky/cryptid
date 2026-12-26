package io.github.aloubyansky.cryptid.scan;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;

import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Property;
import org.cyclonedx.model.component.crypto.RelatedCryptoMaterialProperties;
import org.cyclonedx.model.component.crypto.enums.CryptoFunction;
import org.cyclonedx.model.component.crypto.enums.Primitive;
import org.cyclonedx.model.component.crypto.enums.RelatedCryptoMaterialType;
import org.cyclonedx.model.component.evidence.Occurrence;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.aloubyansky.cryptid.AnalysisInput;
import io.github.aloubyansky.cryptid.AnalysisOptions;
import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.CodeLocation;
import io.github.aloubyansky.cryptid.Cryptid;
import io.github.aloubyansky.cryptid.CryptoInventory;
import io.github.aloubyansky.cryptid.InputArtifact;
import io.github.aloubyansky.cryptid.MethodId;
import io.github.aloubyansky.cryptid.bytecode.Analyzer;
import io.github.aloubyansky.cryptid.bytecode.CallGraph;
import io.github.aloubyansky.cryptid.bytecode.DemandCallIndex;
import io.github.aloubyansky.cryptid.bytecode.Hierarchy;
import io.github.aloubyansky.cryptid.bytecode.JarCache;
import io.github.aloubyansky.cryptid.bytecode.Types;
import io.github.aloubyansky.cryptid.cyclonedx.CbomWriter;
import io.github.aloubyansky.cryptid.spec.Specs;

class BytecodeScannerTest {

    private static final String SOURCE = """
            package org.acme.sample;

            import javax.crypto.Cipher;
            import javax.crypto.KeyGenerator;
            import java.security.MessageDigest;

            public class Sample {
                private static final String DIGEST = "SHA-256";
                private String transformation = "AES/GCM/NoPadding";

                public void run() throws Exception {
                    Cipher c = Cipher.getInstance(transformation);
                    MessageDigest d = MessageDigest.getInstance(DIGEST);
                    KeyGenerator kg = KeyGenerator.getInstance("AES");
                    kg.init(256);
                }
            }
            """;

    @TempDir
    Path tmp;

    /**
     * An element of an array built with constants is one of them: the algorithms a loop tries,
     * as Keycloak's {@code DerUtils.decodePrivateKey} tries RSA and EC.
     */
    @Test
    void constantArrayElementsAreTheirConstants() throws Exception {
        final Path jar = compile("org/acme/der/Der.java", """
                package org.acme.der;
                public class Der {
                    public static java.security.PrivateKey decode(byte[] der) throws Exception {
                        java.security.spec.PKCS8EncodedKeySpec spec = new java.security.spec.PKCS8EncodedKeySpec(der);
                        for (String alg : new String[] {"RSA", "EC"}) {
                            try {
                                return java.security.KeyFactory.getInstance(alg).generatePrivate(spec);
                            } catch (Exception e) {
                                // the next one
                            }
                        }
                        throw new IllegalArgumentException();
                    }
                }
                """);
        final Bom bom;
        try (JarCache jars = new JarCache()) {
            bom = bom(new BytecodeScanner(Specs.load()).scan(jar, coords("org.acme/der/1.0"), List.of(), jars, null));
        }
        final List<String> names = names(bom);
        assertTrue(names.contains("private-key@RSA @ org.acme/der/1.0/org/acme/der/Der.java:7"), names.toString());
        assertTrue(names.contains("private-key@EC @ org.acme/der/1.0/org/acme/der/Der.java:7"), names.toString());
    }

    /** Stubs of Bouncy Castle FIPS's API, compiled apart, so that its classes are outside the analysis, as in Keycloak. */
    private static final Map<String, String> FIPS_STUBS = Map.of(
            "org/bouncycastle/crypto/SymmetricKey.java", "package org.bouncycastle.crypto; public interface SymmetricKey {}",
            "org/bouncycastle/crypto/AsymmetricPrivateKey.java",
            "package org.bouncycastle.crypto; public interface AsymmetricPrivateKey {}",
            "org/bouncycastle/crypto/asymmetric/AsymmetricRSAKey.java",
            "package org.bouncycastle.crypto.asymmetric; public class AsymmetricRSAKey {}",
            "org/bouncycastle/crypto/fips/FipsAES.java",
            """
                    package org.bouncycastle.crypto.fips;
                    public final class FipsAES {
                        public static class WrapParameters {}
                        public static final WrapParameters KW = new WrapParameters();
                        public static final class KeyWrapOperatorFactory {
                            public Object createKeyWrapper(org.bouncycastle.crypto.SymmetricKey key, WrapParameters p) { return null; }
                        }
                    }
                    """,
            "org/bouncycastle/crypto/fips/FipsRSA.java",
            """
                    package org.bouncycastle.crypto.fips;
                    public final class FipsRSA {
                        public static class WrapParameters {}
                        public static final WrapParameters WRAP_PKCS1v1_5 = new WrapParameters();
                        public static final WrapParameters WRAP_OAEP = new WrapParameters();
                        public static final class KeyWrapOperatorFactory {
                            public Object createKeyWrapper(org.bouncycastle.crypto.asymmetric.AsymmetricRSAKey key, WrapParameters p) { return null; }
                        }
                    }
                    """,
            "org/bouncycastle/crypto/fips/FipsEC.java",
            """
                    package org.bouncycastle.crypto.fips;
                    public final class FipsEC {
                        public static class AgreementParameters {}
                        public static final AgreementParameters DH = new AgreementParameters();
                        public static final class DHAgreementFactory {
                            public Object createAgreement(org.bouncycastle.crypto.AsymmetricPrivateKey key, AgreementParameters p) { return null; }
                        }
                    }
                    """);

    /**
     * Bouncy Castle FIPS's API chooses by static fields of its classes, e.g. {@code FipsAES.KW},
     * read where its library isn't analyzed: a names table names them by owner and name. As in
     * Keycloak's {@code keycloak-crypto-fips1402}: AES key wrap with {@code FipsAES.KW}, RSA key
     * wraps whose parameters a constructor stores, chosen by the code creating the object, and an
     * ECDH agreement.
     */
    @Test
    void bouncyCastleFipsChoosesByStaticFields() throws Exception {
        final Path stubs = Files.createDirectories(tmp.resolve("fips-stubs"));
        final List<String> args = new ArrayList<>(List.of("-d", stubs.toString()));
        for (Map.Entry<String, String> e : FIPS_STUBS.entrySet()) {
            final Path src = tmp.resolve("fips-stubs-src").resolve(e.getKey());
            Files.createDirectories(src.getParent());
            Files.writeString(src, e.getValue());
            args.add(src.toString());
        }
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, args.toArray(String[]::new)));
        final Path jar = compile("fips", "org/acme/fips/Fips.java", """
                package org.acme.fips;
                import org.bouncycastle.crypto.fips.*;
                interface Provider {
                    Object rsa(org.bouncycastle.crypto.asymmetric.AsymmetricRSAKey key);
                }
                public class Fips implements Provider {
                    private final FipsRSA.WrapParameters parameters;
                    Fips(FipsRSA.WrapParameters parameters) {
                        this.parameters = parameters;
                    }
                    public Object rsa(org.bouncycastle.crypto.asymmetric.AsymmetricRSAKey key) {
                        return new FipsRSA.KeyWrapOperatorFactory().createKeyWrapper(key, parameters);
                    }
                    static Object aes(org.bouncycastle.crypto.SymmetricKey key) {
                        return new FipsAES.KeyWrapOperatorFactory().createKeyWrapper(key, FipsAES.KW);
                    }
                    static Object ecdh(org.bouncycastle.crypto.AsymmetricPrivateKey key) {
                        return new FipsEC.DHAgreementFactory().createAgreement(key, FipsEC.DH);
                    }
                    static void register(java.util.Map<String, Object> algorithms) {
                        algorithms.put("RSA1_5", new Fips(FipsRSA.WRAP_PKCS1v1_5));
                        algorithms.put("RSA-OAEP", new Fips(FipsRSA.WRAP_OAEP));
                    }
                    static Object use(java.util.Map<String, Provider> providers, String alg,
                            org.bouncycastle.crypto.asymmetric.AsymmetricRSAKey key) {
                        return providers.get(alg).rsa(key);
                    }
                }
                """, stubs);
        final List<String> names = names(scanWithCallers(jar));
        // named as sonar-cryptography's JCA mapper names AESWrap
        assertTrue(names.contains("AES @ org.acme/hash/1.0/org/acme/fips/Fips.java:15"), names.toString());
        // the parameters' objects come from a map no caller fills: each value at the constructor call choosing it
        assertTrue(names.contains("RSA @ org.acme/hash/1.0/org/acme/fips/Fips.java:21"), names.toString());
        assertTrue(names.contains("RSA-OAEP @ org.acme/hash/1.0/org/acme/fips/Fips.java:22"), names.toString());
    }

    private static final String IVS = """
            package org.acme.iv;

            import java.security.Key;
            import javax.crypto.Cipher;
            import javax.crypto.spec.GCMParameterSpec;
            import javax.crypto.spec.IvParameterSpec;

            public class Ivs {
                byte[] known(Key key, byte[] data) throws Exception {
                    Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
                    c.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(new byte[16]));
                    return c.doFinal(data);
                }

                byte[] cbc(Key key, byte[] iv, byte[] data) throws Exception {
                    Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding");
                    c.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(iv));
                    return c.doFinal(data);
                }

                byte[] gcm(Key key, byte[] iv, byte[] data) throws Exception {
                    Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                    c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
                    return c.doFinal(data);
                }
            }
            """;

    /**
     * IVs given to one cipher by a file that only encrypts and one that only decrypts are both
     * reported: attached under {@code ENCRYPT} and {@code DECRYPT}, which the reorganizer moves up
     * to the algorithm, holding one node of a kind, they're one node first.
     */
    @Test
    void ivsUnderEncryptAndDecryptAreBothReported() throws Exception {
        final Path jar = jar("encdec", Map.of("Gcm", """
                package org.acme.hash;
                public class Gcm {
                    public static javax.crypto.Cipher cipher() throws Exception {
                        return javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
                    }
                }
                """, "Enc", """
                package org.acme.hash;
                public class Enc {
                    byte[] encrypt(java.security.Key key, byte[] iv, byte[] data) throws Exception {
                        javax.crypto.Cipher c = Gcm.cipher();
                        c.init(javax.crypto.Cipher.ENCRYPT_MODE, key, new javax.crypto.spec.GCMParameterSpec(128, iv));
                        return c.doFinal(data);
                    }
                }
                """, "Dec", """
                package org.acme.hash;
                public class Dec {
                    byte[] decrypt(java.security.Key key, byte[] iv, byte[] data) throws Exception {
                        javax.crypto.Cipher c = Gcm.cipher();
                        c.init(javax.crypto.Cipher.DECRYPT_MODE, key, new javax.crypto.spec.GCMParameterSpec(128, iv));
                        return c.doFinal(data);
                    }
                }
                """));
        assertEquals(List.of("Dec.java:5", "Enc.java:5"), ivSites(jar));
    }

    /** The sites of a JAR's IVs, by file name and line, each IV checked to be AES-GCM's. */
    private static List<String> ivSites(Path jar) {
        final Bom bom;
        try (JarCache jars = new JarCache()) {
            bom = bom(new BytecodeScanner(Specs.load()).scan(jar, coords("org.acme/iv/1.0"), List.of(), jars, null));
        }
        final List<String> sites = new ArrayList<>();
        for (Component c : bom.getComponents()) {
            final var m = c.getCryptoProperties().getRelatedCryptoMaterialProperties();
            if (m != null && m.getType() == RelatedCryptoMaterialType.INITIALIZATION_VECTOR) {
                assertEquals("initialization-vector@AES-GCM", c.getName());
                c.getEvidence().getOccurrences().forEach(
                        o -> sites.add(o.getLocation().substring(o.getLocation().lastIndexOf('/') + 1) + ":" + o.getLine()));
            }
        }
        Collections.sort(sites);
        return sites;
    }

    /**
     * The IVs given to one cipher at four calls in two files are all reported, as in Keycloak's
     * JWE providers, in {@code keycloak-core} and in {@code keycloak-admin-cli}'s copy: each file's
     * {@code init}s are an event of their own, whose nodes equal the other file's, so what's
     * attached under them, the IVs, goes to the nodes kept; and the IVs under {@code ENCRYPT} and
     * {@code DECRYPT}, which the reorganizer moves up to the algorithm, are one node first.
     */
    @Test
    void ivsGivenToOneCipherInTwoFilesAreAllReported() throws Exception {
        final String provider = """
                package org.acme.hash;
                public class %s {
                    byte[] encrypt(java.security.Key key, byte[] iv, byte[] data) throws Exception {
                        javax.crypto.Cipher c = Gcm.cipher();
                        c.init(javax.crypto.Cipher.ENCRYPT_MODE, key, new javax.crypto.spec.GCMParameterSpec(128, iv));
                        return c.doFinal(data);
                    }

                    byte[] decrypt(java.security.Key key, byte[] iv, byte[] data) throws Exception {
                        javax.crypto.Cipher c = Gcm.cipher();
                        c.init(javax.crypto.Cipher.DECRYPT_MODE, key, new javax.crypto.spec.GCMParameterSpec(128, iv));
                        return c.doFinal(data);
                    }
                }
                """;
        final Path jar = jar("ivs", Map.of("Gcm", """
                package org.acme.hash;
                public class Gcm {
                    public static javax.crypto.Cipher cipher() throws Exception {
                        return javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
                    }
                }
                """, "Core", provider.formatted("Core"), "Copy", provider.formatted("Copy")));
        assertEquals(List.of("Copy.java:11", "Copy.java:5", "Core.java:11", "Core.java:5"), ivSites(jar));
    }

    /**
     * An IV given to a cipher is reported where it's given, for the cipher's algorithm, without a
     * size where no argument states one: the caller's bytes, as in Keycloak's JWE encryption
     * providers, and, for now, a local array, whose length the analyzer doesn't track. Sizes come
     * where a spec's argument states one, e.g. Bouncy Castle's engines' default IV sizes.
     */
    @Test
    void ivsAreReportedWithOrWithoutTheirSize() throws Exception {
        final Path jar = compile("org/acme/iv/Ivs.java", IVS);
        final Bom bom;
        try (JarCache jars = new JarCache()) {
            bom = bom(new BytecodeScanner(Specs.load()).scan(jar, coords("org.acme/iv/1.0"), List.of(), jars, null));
        }
        final Map<String, String> ivs = new TreeMap<>();
        for (Component c : bom.getComponents()) {
            final var m = c.getCryptoProperties().getRelatedCryptoMaterialProperties();
            if (m != null && m.getType() == RelatedCryptoMaterialType.INITIALIZATION_VECTOR) {
                for (Occurrence o : c.getEvidence().getOccurrences()) {
                    ivs.put(o.getLine() + " " + c.getName(), String.valueOf(m.getSize()));
                }
            }
        }
        assertEquals(Map.of("11 initialization-vector@AES-CBC-PKCS5", "null", "17 initialization-vector@3DES-CBC", "null",
                "23 initialization-vector@AES-GCM", "null"), ivs);
    }

    @Test
    void detectsCryptoAssetsInBytecode() throws Exception {
        final Path jar = compile("org/acme/sample/Sample.java", SOURCE);
        final ArtifactScan result;
        try (JarCache jars = new JarCache()) {
            result = new BytecodeScanner(Specs.load()).scan(jar, coords("org.acme/sample/1.0"), List.of(), jars, null);
        }
        final Bom bom = bom(result);
        final Map<String, Occurrence> byName = new TreeMap<>();
        for (Component c : bom.getComponents()) {
            for (Occurrence o : c.getEvidence().getOccurrences()) {
                byName.put(c.getName().replaceAll("@[0-9a-f-]{36}", ""), o);
            }
        }
        // the field value resolves through the constructor's assignment; the cipher's size is its
        // key's, which isn't followed to it, so it's stated by none, not as the enricher's default
        assertTrue(byName.containsKey("AES-GCM"), byName.keySet().toString());
        assertTrue(byName.containsKey("AES-256"), byName.keySet().toString());
        assertTrue(byName.containsKey("SHA256") || byName.containsKey("SHA-256"), byName.keySet().toString());
        final Occurrence digest = byName.getOrDefault("SHA256", byName.get("SHA-256"));
        assertEquals("org.acme/sample/1.0/org/acme/sample/Sample.java", digest.getLocation());
        assertEquals(13, digest.getLine());
        assertTrue(digest.getSymbol().startsWith("org.acme.sample.Sample#"), digest.getSymbol());
        assertTrue(digest.getAdditionalContext().startsWith("java.security.MessageDigest#getInstance"),
                digest.getAdditionalContext());
        assertEquals(1, result.analysis().classes());
        // the result model locates the occurrence in its method and artifact
        final CodeLocation location = result.assets().stream()
                .filter(a -> a.name().equals("SHA256") || a.name().equals("SHA-256"))
                .flatMap(a -> a.occurrences().stream()).findFirst().orElseThrow().location();
        assertEquals(coords("org.acme/sample/1.0"), location.artifact());
        assertEquals("org/acme/sample/Sample.java", location.sourceFile());
        assertEquals("org.acme.sample.Sample", location.method().className());
        assertEquals(
                new MethodId("java.security.MessageDigest", "getInstance", "(Ljava/lang/String;)Ljava/security/MessageDigest;"),
                location.invokedMethod());
    }

    private static final String MAPPING = """
            package org.acme.jose;

            import java.security.Signature;

            public class Signer {
                // maps every algorithm of a family, not only those a signature takes
                static String javaName(String alg) {
                    switch (alg) {
                        case "RS256": return "SHA256withRSA";
                        case "HS256": return "HmacSHA256";
                        case "A128": return "AES";
                        default: throw new IllegalArgumentException(alg);
                    }
                }

                public static Signature signature(String alg) throws Exception {
                    return Signature.getInstance(javaName(alg));
                }
            }
            """;

    /**
     * A value returned by a mapping method may be one the API rejects at runtime; such variants
     * are dropped: a {@code Signature} isn't a MAC or a block cipher.
     */
    @Test
    void dropsVariantsTheApiDoesNotTake() throws Exception {
        final Path jar = compile("org/acme/jose/Signer.java", MAPPING);
        final Bom bom;
        try (JarCache jars = new JarCache()) {
            bom = bom(new BytecodeScanner(Specs.load()).scan(jar, coords("org.acme/jose/1.0"), List.of(), jars, null));
        }
        final List<String> names = bom.getComponents().stream().map(Component::getName).toList();
        assertTrue(names.stream().anyMatch(n -> n.contains("RSA")), names.toString());
        assertTrue(names.stream().noneMatch(n -> n.startsWith("HMAC") || n.startsWith("AES")), names.toString());
    }

    private static final String SECRET = """
            package org.acme.jose;

            import javax.crypto.spec.SecretKeySpec;

            public class Secrets {
                static String javaName(String alg) {
                    switch (alg) {
                        case "RS256": return "SHA256withRSA";
                        case "HS256": return "HmacSHA256";
                        case "S256": return "SHA-256";
                        default: throw new IllegalArgumentException(alg);
                    }
                }

                public static SecretKeySpec key(byte[] secret, String alg) {
                    return new SecretKeySpec(secret, javaName(alg));
                }
            }
            """;

    /**
     * A secret key isn't for an asymmetric algorithm nor for a digest, though {@code SecretKeySpec}
     * takes any name; an HMAC's digest is fine.
     */
    @Test
    void dropsAsymmetricAndDigestVariantsOfSecretKeys() throws Exception {
        final Path jar = compile("org/acme/jose/Secrets.java", SECRET);
        final Bom bom;
        try (JarCache jars = new JarCache()) {
            bom = bom(new BytecodeScanner(Specs.load()).scan(jar, coords("org.acme/jose/1.0"), List.of(), jars, null));
        }
        final List<String> names = bom.getComponents().stream().map(Component::getName).toList();
        assertTrue(names.stream().anyMatch(n -> n.startsWith("HMAC")), names.toString());
        assertTrue(names.stream().noneMatch(n -> n.contains("RSA")), names.toString());
        // SHA-256 only as the HMAC's digest, which isn't a key generator
        final List<Component> digests = bom.getComponents().stream().filter(c -> c.getName().equals("SHA-256")).toList();
        assertTrue(digests.stream().noneMatch(c -> c.getCryptoProperties().getAlgorithmProperties().getCryptoFunctions() != null
                && c.getCryptoProperties().getAlgorithmProperties().getCryptoFunctions().contains(CryptoFunction.KEYGEN)),
                names.toString());
    }

    /** The part of xmlsec's API the fixture uses; cryptid doesn't depend on xmlsec. */
    private static final String XMLCIPHER_STUB = """
            package org.apache.xml.security.encryption;

            import java.security.Key;

            public class XMLCipher {
                public static final String AES_128 = "http://www.w3.org/2001/04/xmlenc#aes128-cbc";
                public static final String AES_256 = "http://www.w3.org/2001/04/xmlenc#aes256-cbc";
                public static final String RSA_OAEP_11 = "http://www.w3.org/2009/xmlenc11#rsa-oaep";
                public static final int ENCRYPT_MODE = 1;
                public static final int WRAP_MODE = 3;

                public static XMLCipher getInstance(String transformation) {
                    return new XMLCipher();
                }

                public static XMLCipher getInstance(String transformation, String canon, String digestMethod) {
                    return new XMLCipher();
                }

                public void init(int mode, Key key) {
                }
            }
            """;

    /** xmlsec's registry, as {@code JCEMapper.registerDefaultAlgorithms} fills it, constructors chained. */
    private static final String JCEMAPPER_STUB = """
            package org.apache.xml.security.algorithms;

            import java.util.Map;
            import java.util.concurrent.ConcurrentHashMap;

            public class JCEMapper {
                private static Map<String, Algorithm> algorithmsMap = new ConcurrentHashMap<>();

                public static void registerDefaultAlgorithms() {
                    algorithmsMap.put("http://www.w3.org/2001/04/xmlenc#aes128-cbc", new Algorithm("AES", "AES/CBC/ISO10126Padding", 128));
                    algorithmsMap.put("http://www.w3.org/2001/04/xmlenc#aes256-cbc", new Algorithm("AES", "AES/CBC/ISO10126Padding", 256));
                    algorithmsMap.put("http://www.w3.org/2009/xmlenc11#rsa-oaep", new Algorithm("RSA", "RSA/ECB/OAEPPadding"));
                }

                public static class Algorithm {
                    final String requiredKey;
                    final String jceName;
                    final int keyLength;

                    public Algorithm(String requiredKey, String jceName) {
                        this(requiredKey, jceName, 0);
                    }

                    public Algorithm(String requiredKey, String jceName, int keyLength) {
                        this.requiredKey = requiredKey;
                        this.jceName = jceName;
                        this.keyLength = keyLength;
                    }
                }
            }
            """;

    private static final String XML_ENCRYPTION = """
            package org.acme.saml;

            import java.security.Key;
            import org.apache.xml.security.encryption.XMLCipher;

            public class Encrypt {
                private static String url(int keySize) {
                    switch (keySize) {
                        case 256: return XMLCipher.AES_256;
                        default: return XMLCipher.AES_128;
                    }
                }

                public void encrypt(Key secret, Key publicKey, int keySize) {
                    XMLCipher keyCipher = XMLCipher.getInstance(XMLCipher.RSA_OAEP_11, null, null);
                    keyCipher.init(XMLCipher.WRAP_MODE, publicKey);
                    XMLCipher cipher = XMLCipher.getInstance(url(keySize));
                    cipher.init(XMLCipher.ENCRYPT_MODE, secret);
                }

                public void unknown() {
                    XMLCipher.getInstance("http://example.com/not-an-algorithm");
                }
            }
            """;

    /**
     * xmlsec's algorithm URIs are translated to the JCA names xmlsec registers them under, read
     * from the analyzed xmlsec's {@code JCEMapper}; other URIs are dropped.
     */
    @Test
    void detectsXmlEncryptionAlgorithms() throws Exception {
        compile("xmlsec", "org/apache/xml/security/algorithms/JCEMapper.java", JCEMAPPER_STUB, null);
        final Path stub = compile("xmlsec", "org/apache/xml/security/encryption/XMLCipher.java", XMLCIPHER_STUB, null);
        final Path jar = compile("saml", "org/acme/saml/Encrypt.java", XML_ENCRYPTION, stub);
        final ArtifactCoordinates xmlsec = coords("org.apache.santuario/xmlsec/1.0");
        final ArtifactCoordinates saml = coords("org.acme/saml/1.0");
        final CryptoInventory inventory = Cryptid.builder().build().analyze(AnalysisInput.builder()
                .artifacts(List.of(InputArtifact.builder(xmlsec, stub).dependencies(List.of()).build(),
                        InputArtifact.builder(saml, jar).dependencies(List.of(xmlsec)).build()))
                .build(), AnalysisOptions.builder().reachability(false).build());
        final Bom bom = CbomWriter.toBom(inventory, c -> List.of(), null);
        final Map<String, Component> byName = new TreeMap<>();
        bom.getComponents().forEach(c -> byName.put(c.getName(), c));
        assertTrue(byName.keySet().containsAll(Set.of("AES-128-CBC-ISO 10126", "AES-256-CBC-ISO 10126", "RSA-OAEP")),
                byName.keySet().toString());
        assertTrue(byName.keySet().stream().noneMatch(n -> n.contains("example.com")), byName.keySet().toString());
        final Component aes = byName.get("AES-128-CBC-ISO 10126");
        assertEquals(List.of(CryptoFunction.ENCRYPT), aes.getCryptoProperties().getAlgorithmProperties().getCryptoFunctions());
    }

    private static final String CONTENT_SIGNER = """
            package org.acme.cert;

            import java.security.PrivateKey;
            import org.bouncycastle.operator.ContentSigner;
            import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

            public class Certs {
                public ContentSigner rsa(PrivateKey key) throws Exception {
                    JcaContentSignerBuilder builder = new JcaContentSignerBuilder("SHA256WithRSAEncryption");
                    return builder.build(key);
                }

                public ContentSigner ec(PrivateKey key) throws Exception {
                    return new JcaContentSignerBuilder("SHA256WithECDSA").setProvider("BC").build(key);
                }

                public ContentSigner pss(PrivateKey key) throws Exception {
                    return new JcaContentSignerBuilder("SHA384WITHRSAANDMGF1").build(key);
                }
            }
            """;

    /**
     * A provider registering signature names as Bouncy Castle's {@code RSA} does in {@code
     * addDigestSignature} and {@code addPSSSignature}: {@code SHA256WITHRSASSA-PSS} an alias of
     * {@code SHA256WITHRSAANDMGF1} for MGF1 only. Concatenated with {@code String.concat}, which the
     * reading folds, as Bouncy Castle's {@code +} compiled for Java 8.
     */
    private static final String BC_LIKE_PROVIDER = """
            package org.acme.provider;

            import java.security.Provider;

            public final class AcmeProvider extends Provider {
                public AcmeProvider() {
                    super("ACME", "1.0", "test");
                    digest("SHA256");
                    digest("SHA384");
                    digest("SHA512");
                    pss("SHA256", "MGF1");
                    pss("SHA384", "MGF1");
                    pss("SHA512", "MGF1");
                    pss("SHA256", "SHAKE128");
                    put("Signature.SHA256WITHECDSA", "org.acme.provider.Ecdsa");
                }

                private void digest(String digest) {
                    put("Signature.".concat(digest).concat("WITHRSA"), "org.acme.provider.Rsa");
                    put("Alg.Alias.Signature.".concat(digest).concat("withRSA"), digest.concat("WITHRSA"));
                    put("Alg.Alias.Signature.".concat(digest).concat("WithRSAEncryption"), digest.concat("WITHRSA"));
                }

                private void pss(String digest, String mgf) {
                    String stem = "WITHRSAAND".concat(mgf);
                    if (mgf.equals("MGF1")) {
                        put("Alg.Alias.Signature.".concat(digest).concat("WITHRSASSA-PSS"), digest.concat(stem));
                    }
                    put("Alg.Alias.Signature.".concat(digest).concat("withRSAand").concat(mgf), digest.concat(stem));
                    put("Signature.".concat(digest).concat(stem), "org.acme.provider.Pss");
                }
            }
            """;

    /**
     * Analyzes a JAR with a provider registering names as Bouncy Castle's does, the JAR depending
     * on it, as a run with Bouncy Castle in the SBOM.
     */
    private Bom analyzeWithProvider(String name, Path jar) throws IOException {
        final Path provider = compile("provider", "org/acme/provider/AcmeProvider.java", BC_LIKE_PROVIDER, null);
        final ArtifactCoordinates p = coords("org.acme/provider/1.0");
        final CryptoInventory inventory = Cryptid.builder().build().analyze(AnalysisInput.builder()
                .artifacts(List.of(InputArtifact.builder(p, provider).dependencies(List.of()).build(),
                        InputArtifact.builder(coords("org.acme/" + name + "/1.0"), jar).dependencies(List.of(p)).build()))
                .build(), AnalysisOptions.builder().reachability(false).build());
        return CbomWriter.toBom(inventory, c -> List.of(), null);
    }

    /**
     * Bouncy Castle's names for signature algorithms are replaced by other names of their services
     * the translators read, as the providers in the analyzed artifacts register them.
     */
    @Test
    void detectsBouncyCastleContentSigners() throws Exception {
        final Path jar = compile("cert", "org/acme/cert/Certs.java", CONTENT_SIGNER,
                Path.of(System.getProperty("java.class.path")));
        final Bom bom = analyzeWithProvider("cert", jar);
        final Map<String, Component> byName = new TreeMap<>();
        bom.getComponents().forEach(c -> byName.put(c.getName(), c));
        assertTrue(byName.keySet().containsAll(Set.of("RSA-PKCS1-1.5-SHA-256", "ECDSA-SHA-256", "RSA-PSS", "SHA-384")),
                byName.keySet().toString());
        // build(key) signs, also through setProvider, which returns the builder
        assertEquals(List.of(CryptoFunction.SIGN),
                byName.get("RSA-PKCS1-1.5-SHA-256").getCryptoProperties().getAlgorithmProperties().getCryptoFunctions());
        assertEquals(List.of(CryptoFunction.SIGN),
                byName.get("ECDSA-SHA-256").getCryptoProperties().getAlgorithmProperties().getCryptoFunctions());
    }

    private static final String JCA_PSS = """
            package org.acme.jose;

            import java.security.Signature;

            public class Pss {
                public byte[] ps256(byte[] data) throws Exception {
                    Signature signature = Signature.getInstance("SHA256withRSAandMGF1");
                    signature.update(data);
                    return signature.sign();
                }

                public boolean ps512(byte[] data, byte[] sig) throws Exception {
                    Signature signature = Signature.getInstance("SHA512withRSAandMGF1", "BC");
                    signature.update(data);
                    return signature.verify(sig);
                }

                public Signature rs256() throws Exception {
                    return Signature.getInstance("SHA256WithRSAEncryption");
                }
            }
            """;

    /**
     * The JCA names Bouncy Castle's provider registers for RSA-PSS ({@code SHA256withRSAandMGF1}, as
     * Keycloak's PS256) and PKCS#1 are replaced by other names of their services the translators
     * read. Without a provider registering them, they stay names.
     */
    @Test
    void detectsJcaProviderSignatureNames() throws Exception {
        final Path jar = compile("org/acme/jose/Pss.java", JCA_PSS);
        final Bom without;
        try (JarCache jars = new JarCache()) {
            without = bom(new BytecodeScanner(Specs.load()).scan(jar, coords("org.acme/jose/1.0"), List.of(), jars, null));
        }
        assertTrue(without.getComponents().stream().anyMatch(c -> c.getName().equals("SHA256withRSAandMGF1")),
                without.getComponents().stream().map(Component::getName).toList().toString());
        final Bom bom = analyzeWithProvider("jose", jar);
        final Map<String, Component> byName = new TreeMap<>();
        bom.getComponents().forEach(c -> byName.put(c.getName(), c));
        assertTrue(byName.keySet().containsAll(Set.of("RSA-PSS", "SHA-256", "SHA-512", "RSA-PKCS1-1.5-SHA-256")),
                byName.keySet().toString());
        assertTrue(
                byName.keySet().stream()
                        .noneMatch(n -> n.toUpperCase().contains("MGF1") || n.toUpperCase().contains("ENCRYPTION")),
                byName.keySet().toString());
        // two assets of that name: one signing, one verifying
        final Set<CryptoFunction> functions = new HashSet<>();
        bom.getComponents().stream().filter(c -> c.getName().equals("RSA-PSS"))
                .forEach(c -> functions.addAll(c.getCryptoProperties().getAlgorithmProperties().getCryptoFunctions()));
        assertEquals(Set.of(CryptoFunction.SIGN, CryptoFunction.VERIFY), functions);
    }

    /** A library API whose constructor delegates to another specified one, as bcpkix's does. */
    private static final String DELEGATING_API = """
            package org.bouncycastle.operator.jcajce;

            import java.security.PrivateKey;
            import java.security.spec.AlgorithmParameterSpec;

            public class JcaContentSignerBuilder {
                public JcaContentSignerBuilder(String signatureAlgorithm) {
                    this(signatureAlgorithm, (AlgorithmParameterSpec) null);
                }

                public JcaContentSignerBuilder(String signatureAlgorithm, AlgorithmParameterSpec params) {
                }

                public Object build(PrivateKey key) {
                    return null;
                }
            }
            """;

    private static final String API_CALLER = """
            package org.acme.certs;

            import java.security.PrivateKey;
            import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

            public class Signer {
                public Object signer(PrivateKey key) {
                    return new JcaContentSignerBuilder("SHA256withRSA").build(key);
                }
            }
            """;

    /**
     * A value an API passes on inside its library isn't reported at the caller again when the
     * caller's call is itself a finding, with its own events.
     */
    @Test
    void doesNotReportCallersOfApisTwice() throws Exception {
        final Path lib = compile("signer-lib", "org/bouncycastle/operator/jcajce/JcaContentSignerBuilder.java", DELEGATING_API,
                null);
        final Path app = compile("signer-app", "org/acme/certs/Signer.java", API_CALLER, lib);
        final BytecodeScanner scanner = new BytecodeScanner(Specs.load());
        try (JarCache jars = new JarCache()) {
            final Analysis a = read(jars, Map.of(coords("org.acme/lib/1.0"), lib, coords("org.acme/app/1.0"), app));
            final Bom libBom = bom(a.scan(scanner, lib, coords("org.acme/lib/1.0"), jars));
            final List<String> inApp = libBom.getComponents() == null ? List.of()
                    : libBom.getComponents().stream()
                            .filter(c -> c.getEvidence().getOccurrences().stream()
                                    .anyMatch(o -> o.getLocation().startsWith("org.acme/app/")))
                            .map(Component::getName).toList();
            assertEquals(List.of(), inApp);
            final Bom appBom = bom(a.scan(scanner, app, coords("org.acme/app/1.0"), jars));
            final Component rsa = appBom.getComponents().stream().filter(c -> c.getName().equals("RSA-PKCS1-1.5-SHA-256"))
                    .findFirst().orElseThrow(() -> new AssertionError(names(appBom)));
            assertEquals(List.of(CryptoFunction.SIGN), rsa.getCryptoProperties().getAlgorithmProperties().getCryptoFunctions());
        }
    }

    private static final String OPEN_VALUES = """
            package org.acme.open;

            import java.security.MessageDigest;

            public class Digests {
                static MessageDigest local(boolean b) throws Exception {
                    return MessageDigest.getInstance(b ? "SHA-256" : System.getProperty("digest"));
                }

                static MessageDigest helper(String name) throws Exception {
                    return MessageDigest.getInstance(name);
                }

                static void callers(boolean b) throws Exception {
                    helper("SHA-384");
                    helper(b ? "SHA-512" : System.getProperty("digest"));
                }
            }
            """;

    /**
     * An occurrence whose value may be other than the constants found, e.g. a runtime value on
     * another path, says so where the value is chosen: at the API call for its own value, at the
     * caller for a value a caller passes; a caller passing a constant only isn't open.
     */
    @Test
    void marksOccurrencesWhoseValuesAreOpen() throws Exception {
        final Path jar = compile("open", "org/acme/open/Digests.java", OPEN_VALUES, null);
        try (JarCache jars = new JarCache()) {
            final Analysis a = read(jars, Map.of(coords("org.acme/open/1.0"), jar));
            final Bom bom = bom(a.scan(new BytecodeScanner(Specs.load()), jar, coords("org.acme/open/1.0"), jars));
            final Map<String, Boolean> open = new TreeMap<>();
            for (Component c : bom.getComponents()) {
                final Set<String> refs = c.getProperties() == null ? Set.of()
                        : c.getProperties().stream()
                                .filter(pr -> pr.getName().equals("cryptid:open-values")).map(Property::getValue)
                                .collect(Collectors.toSet());
                for (Occurrence o : c.getEvidence().getOccurrences()) {
                    open.put(c.getName() + ":" + o.getLine(), refs.contains(o.getBomRef()));
                }
            }
            assertEquals(Map.of("SHA-256:7", true, "SHA-384:15", false, "SHA-512:16", true), open);
        }
    }

    private static final String OVERRIDES = """
            package org.acme.disp;

            import java.security.MessageDigest;

            public class Dispatch {
                abstract static class Hashes {
                    abstract String algorithm();
                    byte[] hash(byte[] in) throws Exception {
                        return MessageDigest.getInstance(algorithm()).digest(in);
                    }
                }
                static final class Sha256 extends Hashes { String algorithm() { return "SHA-256"; } }
                static final class Sha384 extends Hashes { String algorithm() { return "SHA-384"; } }

                abstract static class Named {
                    abstract String algorithm();
                    byte[] hash(byte[] in) throws Exception {
                        return MessageDigest.getInstance(algorithm()).digest(in);
                    }
                }
                static final class Sha512 extends Named { String algorithm() { return "SHA-512"; } }
                static final class Configured extends Named {
                    String algorithm() { return System.getProperty("digest"); }
                }
            }
            """;

    /**
     * A call that can run several methods returns what its analyzed overrides return: the
     * constants all of them return at line 9, and at line 18 a constant and a value chosen at
     * runtime, so the value there is open.
     */
    @Test
    void aCallRunningSeveralMethodsReturnsWhatTheirOverridesReturn() throws Exception {
        final Path jar = compile("overrides", "org/acme/disp/Dispatch.java", OVERRIDES, null);
        try (JarCache jars = new JarCache()) {
            final Analysis a = read(jars, Map.of(coords("org.acme/disp/1.0"), jar));
            final Bom bom = bom(a.scan(new BytecodeScanner(Specs.load()), jar, coords("org.acme/disp/1.0"), jars));
            final Map<String, Boolean> open = new TreeMap<>();
            for (Component c : bom.getComponents() == null ? List.<Component> of() : bom.getComponents()) {
                final Set<String> refs = c.getProperties() == null ? Set.of()
                        : c.getProperties().stream()
                                .filter(pr -> pr.getName().equals("cryptid:open-values")).map(Property::getValue)
                                .collect(Collectors.toSet());
                for (Occurrence o : c.getEvidence().getOccurrences()) {
                    open.put(c.getName() + ":" + o.getLine(), refs.contains(o.getBomRef()));
                }
            }
            assertEquals(Map.of("SHA-256:9", false, "SHA-384:9", false, "SHA-512:18", true), open);
        }
    }

    private static final String ARGON2 = """
            package org.acme.hash;

            import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
            import org.bouncycastle.crypto.params.Argon2Parameters;

            public class Hasher {
                public byte[] hash(char[] password, byte[] salt) {
                    Argon2Parameters parameters = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                            .withSalt(salt).withIterations(3).withMemoryAsKB(65536).build();
                    Argon2BytesGenerator generator = new Argon2BytesGenerator();
                    generator.init(parameters);
                    byte[] result = new byte[32];
                    generator.generateBytes(password, result);
                    return result;
                }
            }
            """;

    /** Argon2 has no rule upstream and no model class; it is a password-based KDF of cryptid's own. */
    @Test
    void detectsArgon2() throws Exception {
        final Path jar = compile("argon2", "org/acme/hash/Hasher.java", ARGON2, Path.of(System.getProperty("java.class.path")));
        final Bom bom;
        try (JarCache jars = new JarCache()) {
            bom = bom(new BytecodeScanner(Specs.load()).scan(jar, coords("org.acme/hash/1.0"), List.of(), jars, null));
        }
        final Component argon2 = (bom.getComponents() == null ? List.<Component> of() : bom.getComponents()).stream()
                .filter(c -> c.getName().equals("Argon2")).findFirst()
                .orElseThrow(() -> new AssertionError(bom.getComponents() == null ? "no components" : names(bom).toString()));
        assertEquals(Primitive.KDF, argon2.getCryptoProperties().getAlgorithmProperties().getPrimitive());
        assertEquals(10, argon2.getEvidence().getOccurrences().get(0).getLine());
    }

    /** Spring Security's bcrypt encoder, its constructors as they are. */
    private static final String BCRYPT_ENCODER_STUB = """
            package org.springframework.security.crypto.bcrypt;

            public class BCryptPasswordEncoder {
                public BCryptPasswordEncoder() {
                }

                public BCryptPasswordEncoder(int strength) {
                }

                public String encode(CharSequence rawPassword) {
                    return rawPassword.toString();
                }
            }
            """;

    /** An encoder of bcrypt as Jenkins' {@code JBCryptEncoder} is, and one created with a strength. */
    private static final String BCRYPT = """
            package org.acme.users;

            import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

            public class Passwords {
                static final class Encoder extends BCryptPasswordEncoder {
                    Encoder() {
                        super();
                    }
                }

                public String hash(String password) {
                    return new Encoder().encode(password);
                }

                public String strong(String password) {
                    return new BCryptPasswordEncoder(12).encode(password);
                }
            }
            """;

    /**
     * bcrypt, as Spring Security implements it in plain Java, with no JCA or Bouncy Castle call: the
     * encoder's construction is the use; a subclass's {@code super()} is part of the implementation,
     * the encoder being one of the implementation types.
     */
    @Test
    void detectsBCryptEncoders() throws Exception {
        final Path stub = compile("spring", "org/springframework/security/crypto/bcrypt/BCryptPasswordEncoder.java",
                BCRYPT_ENCODER_STUB, null);
        final Path jar = compile("users", "org/acme/users/Passwords.java", BCRYPT, stub);
        final Bom bom;
        try (JarCache jars = new JarCache()) {
            bom = bom(new BytecodeScanner(Specs.load()).scan(jar, coords("org.acme/users/1.0"), List.of(stub), jars, null));
        }
        final List<Component> bcrypt = (bom.getComponents() == null ? List.<Component> of() : bom.getComponents()).stream()
                .filter(c -> c.getName().equals("bcrypt")).toList();
        assertEquals(1, bcrypt.size(), names(bom).toString());
        assertEquals(Primitive.KDF, bcrypt.get(0).getCryptoProperties().getAlgorithmProperties().getPrimitive());
        // the subclass's super(), the subclass's construction, and the new with a strength
        assertEquals(Set.of(8, 13, 17), bcrypt.get(0).getEvidence().getOccurrences().stream().map(o -> o.getLine())
                .collect(Collectors.toSet()));
    }

    private static final String KEY_LENGTH = """
            package org.acme.ssh;

            import org.bouncycastle.crypto.BufferedBlockCipher;
            import org.bouncycastle.crypto.DefaultBufferedBlockCipher;
            import org.bouncycastle.crypto.engines.AESEngine;
            import org.bouncycastle.crypto.modes.CBCBlockCipher;
            import org.bouncycastle.crypto.params.KeyParameter;
            import org.bouncycastle.crypto.params.ParametersWithIV;

            public class Decrypt {
                public BufferedBlockCipher aes256(byte[] key, byte[] iv) {
                    BufferedBlockCipher cipher = new DefaultBufferedBlockCipher(CBCBlockCipher.newInstance(AESEngine.newInstance()));
                    cipher.init(false, new ParametersWithIV(new KeyParameter(key, 0, 32), iv));
                    return cipher;
                }
            }
            """;

    /** {@code KeyParameter}'s length is in bytes, which the rule read as bits (a correction in the specs). */
    @Test
    void readsKeyLengthsInBytes() throws Exception {
        final Path jar = compile("ssh", "org/acme/ssh/Decrypt.java", KEY_LENGTH,
                Path.of(System.getProperty("java.class.path")));
        final Bom bom;
        try (JarCache jars = new JarCache()) {
            bom = bom(new BytecodeScanner(Specs.load()).scan(jar, coords("org.acme/ssh/1.0"), List.of(), jars, null));
        }
        final List<String> names = names(bom);
        assertTrue(names.stream().anyMatch(n -> n.startsWith("AES-256")), names.toString());
        assertTrue(names.stream().noneMatch(n -> n.startsWith("AES-32")), names.toString());
    }

    private static final String KEY_WRAP = """
            package org.acme.wrap;

            import org.bouncycastle.crypto.Wrapper;
            import org.bouncycastle.crypto.engines.AESWrapEngine;
            import org.bouncycastle.crypto.params.KeyParameter;

            public class KeyWrapping {
                public byte[] wrap(byte[] kek, byte[] key) {
                    Wrapper wrapper = new AESWrapEngine();
                    wrapper.init(true, new KeyParameter(kek));
                    return wrapper.wrap(key, 0, key.length);
                }
            }
            """;

    /**
     * A key wrap is 1.7's {@code key-wrap}, which sonar-cryptography's output, written before 1.7,
     * makes {@code other}.
     */
    @Test
    void keyWrapsAreKeyWraps() throws Exception {
        final Path jar = compile("keywrap", "org/acme/wrap/KeyWrapping.java", KEY_WRAP,
                Path.of(System.getProperty("java.class.path")));
        final Bom bom;
        try (JarCache jars = new JarCache()) {
            bom = bom(new BytecodeScanner(Specs.load()).scan(jar, coords("org.acme/keywrap/1.0"), List.of(), jars, null));
        }
        final List<Component> aes = bom.getComponents().stream()
                .filter(c -> c.getName().startsWith("AES") && c.getCryptoProperties().getAlgorithmProperties() != null)
                .toList();
        assertEquals(List.of(Primitive.KEY_WRAP),
                aes.stream().map(c -> c.getCryptoProperties().getAlgorithmProperties().getPrimitive())
                        .distinct().toList(),
                names(bom).toString());
    }

    private static final String RUNTIME = """
            package org.acme.hash;

            import java.security.MessageDigest;
            import javax.crypto.Cipher;
            import javax.crypto.Mac;
            import javax.crypto.spec.IvParameterSpec;
            import javax.crypto.spec.SecretKeySpec;

            public class Runtime {
                public void cipher() throws Exception {
                    Cipher c = Cipher.getInstance(System.getenv("T"));
                    c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[32], "AES"), new IvParameterSpec(new byte[16]));
                }

                public void mac() throws Exception {
                    Mac.getInstance(System.getenv("M"));
                }

                static MessageDigest digest(String name) throws Exception {
                    return MessageDigest.getInstance(name);
                }

                public void constant() throws Exception {
                    digest("SHA-256");
                }

                public void configured() throws Exception {
                    digest(System.getProperty("digest"));
                }

                public void pss(boolean b) throws Exception {
                    java.security.Signature s = java.security.Signature.getInstance("RSASSA-PSS");
                    s.setParameter(new java.security.spec.PSSParameterSpec(b ? "SHA-256" : System.getenv("D"), "MGF1",
                            java.security.spec.MGF1ParameterSpec.SHA256, 32, 1));
                }
            }
            """;

    /**
     * An algorithm nothing is known about is an {@code unknown} one of the API's kind, where it's
     * chosen: at the call, or at a caller passing a runtime value; what the code fixes about the
     * object, e.g. a cipher's IV, belongs to it; each occurrence says why.
     */
    @Test
    void algorithmsChosenAtRuntimeAreUnknownOnesOfTheApisKind() throws Exception {
        final Bom bom = scanWithCallers(jar(tmp, "runtime", Map.of("Runtime", RUNTIME)));
        final Map<String, List<Integer>> unknown = new TreeMap<>();
        final List<String> unresolved = new ArrayList<>();
        for (Component c : bom.getComponents()) {
            if (c.getName().equals("unknown")) {
                unknown.put(c.getCryptoProperties().getAlgorithmProperties().getPrimitive().getName(),
                        c.getEvidence().getOccurrences().stream().map(o -> o.getLine()).toList());
                c.getProperties().stream().filter(p -> p.getName().equals("cryptid:unresolved"))
                        .forEach(p -> unresolved.add(p.getValue().substring(p.getValue().indexOf(' ') + 1)));
            }
        }
        assertEquals(Map.of("unknown", List.of(11), "mac", List.of(16), "hash", List.of(28)), unknown);
        assertEquals(List.of("call java/lang/System.getenv org/acme/hash/Runtime.cipher()V:11",
                "call java/lang/System.getenv org/acme/hash/Runtime.mac()V:16",
                "call java/lang/System.getProperty org/acme/hash/Runtime.configured()V:28"), unresolved);
        // the constant a caller passes is reported as before
        assertTrue(names(bom).contains("SHA-256 @ org.acme/hash/1.0/org/acme/hash/Runtime.java:24"), names(bom).toString());
        assertTrue(names(bom).contains("initialization-vector@unknown @ org.acme/hash/1.0/org/acme/hash/Runtime.java:12"),
                names(bom).toString());
        // an argument's marks go to the assets it gives: the digest's, open, not the constant MGF's
        assertEquals(List.of("open-values", "unresolved call java/lang/System.getenv"), marksAt(bom, "SHA-256", 33));
        assertEquals(List.of(), marksAt(bom, "MGF1", 33));
    }

    /** The marks of an asset's occurrence at a line of the fixture: open, then each cause's kind and detail. */
    private static List<String> marksAt(Bom bom, String name, int line) {
        final List<String> marks = new ArrayList<>();
        for (Component c : bom.getComponents()) {
            if (!c.getName().equals(name) || c.getEvidence() == null) {
                continue;
            }
            final List<Occurrence> occ = c.getEvidence().getOccurrences();
            for (int i = 0; i < occ.size(); i++) {
                if (occ.get(i).getLine() == null || occ.get(i).getLine() != line) {
                    continue;
                }
                final String ref = c.getBomRef() + "/occurrence/" + i;
                for (Property p : c.getProperties() == null ? List.<Property> of() : c.getProperties()) {
                    if (p.getName().equals("cryptid:open-values") && List.of(p.getValue().split(" ")).contains(ref)) {
                        marks.add("open-values");
                    } else if (p.getName().equals("cryptid:unresolved") && p.getValue().startsWith(ref + " ")) {
                        final String[] parts = p.getValue().split(" ");
                        marks.add("unresolved " + parts[1] + " " + parts[2]);
                    }
                }
            }
        }
        return marks;
    }

    private static final String WRAPPER = """
            package org.acme.wrap;

            import java.security.MessageDigest;

            public final class Digests {
                public static byte[] hash(String algorithm, byte[] data) throws Exception {
                    return digest(algorithm).digest(data);
                }

                private static MessageDigest digest(String name) throws Exception {
                    return MessageDigest.getInstance(name);
                }
            }
            """;

    private static final String CALLER = """
            package org.acme.app;

            import org.acme.wrap.Digests;

            public class App {
                public void run() throws Exception {
                    Digests.hash("SHA-512", new byte[0]);
                }
            }
            """;

    @Test
    void resolvesValuesPassedFromCallersInOtherJars() throws Exception {
        final Path wrapper = compile("wrapper", "org/acme/wrap/Digests.java", WRAPPER, null);
        final Path app = compile("app", "org/acme/app/App.java", CALLER, wrapper);
        final BytecodeScanner scanner = new BytecodeScanner(Specs.load());
        final Bom bom;
        try (JarCache jars = new JarCache()) {
            final ArtifactCoordinates wrap = coords("org.acme/wrap/1.0");
            final Analysis a = read(jars, Map.of(wrap, wrapper, coords("org.acme/app/1.0"), app));
            // within the wrapper alone, the algorithm is unknown
            assertTrue(bom(scanner.scan(wrapper, wrap, List.of(), jars, null)).getComponents() == null
                    || bom(scanner.scan(wrapper, wrap, List.of(), jars, null)).getComponents().isEmpty());
            bom = bom(a.scan(scanner, wrapper, wrap, jars));
            // the candidate methods: only the method calling MessageDigest, and the same CBOM from them
            final BytecodeScanner.CandidateMethods candidates = scanner.prepare(wrapper, a.types(wrap), jars);
            assertEquals(List.of("org/acme/wrap/Digests.digest(Ljava/lang/String;)Ljava/security/MessageDigest;"),
                    candidates.methods().stream().map(Analyzer.MethodResult::method).toList());
            final Bom fromCandidates = bom(scanner.scan(wrapper, wrap, a.types(wrap), jars, a.callers(), candidates));
            assertEquals(names(bom), names(fromCandidates));
        }
        final Component digest = bom.getComponents().stream()
                .filter(c -> c.getName().replace("-", "").equals("SHA512"))
                .findFirst()
                .orElseThrow(() -> new AssertionError(bom.getComponents().stream().map(Component::getName).toList()));
        // two hops (App.run -> Digests.hash -> Digests.digest), located where the value is chosen
        final Occurrence o = digest.getEvidence().getOccurrences().get(0);
        assertEquals("org.acme/app/1.0/org/acme/app/App.java", o.getLocation());
        assertEquals(7, o.getLine());
    }

    private static final String SETTINGS = """
            package org.acme.conf;

            public final class Settings {
                public static final String DIGEST = System.getProperty("digest");
                public static final String PROVIDER = System.getProperty("provider");
            }
            """;

    private static final String SETTINGS_USER = """
            package org.acme.app;

            import java.security.MessageDigest;
            import org.acme.conf.Settings;

            public class Hashing {
                public void run() throws Exception {
                    MessageDigest.getInstance(Settings.DIGEST);
                    MessageDigest.getInstance("SHA-256", Settings.PROVIDER);
                }
            }
            """;

    /**
     * A string field of a class in another analyzed JAR, set from {@code System.getProperty} there:
     * its value is resolved across artifacts rather than taking the field's name as a value, so a
     * digest chosen by it is unknown, its cause the read of the field in the JAR choosing the
     * digest, through the {@code System.getProperty} call in the other.
     */
    @Test
    void stringFieldsOfOtherAnalyzedJarsAreUnknownNotNames() throws Exception {
        final Path conf = compile("conf", "org/acme/conf/Settings.java", SETTINGS, null);
        final Path app = compile("hashing", "org/acme/app/Hashing.java", SETTINGS_USER, conf);
        final Bom bom;
        try (JarCache jars = new JarCache()) {
            final ArtifactCoordinates hashing = coords("org.acme/hashing/1.0");
            bom = bom(read(jars, Map.of(coords("org.acme/conf/1.0"), conf, hashing, app)).scan(
                    new BytecodeScanner(Specs.load()), app,
                    hashing, jars));
        }
        assertEquals(List.of("SHA-256 @ org.acme/hashing/1.0/org/acme/app/Hashing.java:9",
                "unknown @ org.acme/hashing/1.0/org/acme/app/Hashing.java:8"), names(bom));
        final Component unknown = bom.getComponents().stream().filter(c -> c.getName().equals("unknown")).findFirst()
                .orElseThrow();
        // said where this JAR reads the field, then where the other set it
        assertEquals(List.of("field org/acme/conf/Settings.DIGEST org/acme/app/Hashing.run()V:8"
                + " via call java/lang/System.getProperty org/acme/conf/Settings.<clinit>()V:4"),
                unknown.getProperties().stream()
                        .filter(p -> p.getName().equals("cryptid:unresolved"))
                        .map(p -> p.getValue().substring(p.getValue().indexOf(' ') + 1)).toList());
    }

    private static final String FIELD_CALLER = """
            package org.acme.app;

            import org.acme.wrap.Digests;

            public class Configured {
                static final class Conf {
                    final String algorithm;

                    Conf(String algorithm) {
                        this.algorithm = algorithm;
                    }
                }

                public void run() throws Exception {
                    Conf digest = new Conf("SHA-384");
                    Digests.hash(digest.algorithm, new byte[0]);
                }

                public String label() {
                    Conf label = new Conf("SHA-1");
                    return label.algorithm;
                }
            }
            """;

    /**
     * A caller in another JAR passing a field of an object it created: the value is that
     * object's, chosen at its constructor call in the caller's JAR, and not every value the field
     * holds over the objects of its class ({@code "SHA-1"} is a label). The caller's analysis
     * expands the field through the calls on its objects, since its object ids mean nothing in
     * the JAR scanned.
     */
    @Test
    void resolvesFieldsOfObjectsCallersInOtherJarsPass() throws Exception {
        final Path wrapper = compile("wrapper", "org/acme/wrap/Digests.java", WRAPPER, null);
        final Path app = compile("configured", "org/acme/app/Configured.java", FIELD_CALLER, wrapper);
        final Bom bom;
        try (JarCache jars = new JarCache()) {
            final ArtifactCoordinates wrap = coords("org.acme/wrap/1.0");
            bom = bom(read(jars, Map.of(wrap, wrapper, coords("org.acme/app/1.0"), app)).scan(new BytecodeScanner(Specs.load()),
                    wrapper,
                    wrap, jars));
        }
        assertEquals(List.of("SHA-384 @ org.acme/app/1.0/org/acme/app/Configured.java:15"), names(bom));
    }

    private static final String DEEP_WRAPPER = """
            package org.acme.deep;

            import java.security.MessageDigest;

            public final class Layers {
                public static MessageDigest level1(String algorithm) throws Exception {
                    return level2(algorithm);
                }

                public static MessageDigest level2(String algorithm) throws Exception {
                    return level3(algorithm);
                }

                public static MessageDigest level3(String algorithm) throws Exception {
                    return level4(algorithm);
                }

                public static MessageDigest level4(String algorithm) throws Exception {
                    return level5(algorithm);
                }

                public static MessageDigest level5(String algorithm) throws Exception {
                    return level6(algorithm);
                }

                public static MessageDigest level6(String algorithm) throws Exception {
                    return level7(algorithm);
                }

                public static MessageDigest level7(String algorithm) throws Exception {
                    return level8(algorithm);
                }

                public static MessageDigest level8(String algorithm) throws Exception {
                    return MessageDigest.getInstance(algorithm);
                }
            }
            """;

    private static final String DEEP_CALLER = """
            package org.acme.app;

            import org.acme.deep.Layers;

            public class App {
                public void run() throws Exception {
                    Layers.level1("SHA3-256");
                }
            }
            """;

    /** A value passed down any number of wrappers, here 8 in another JAR, is found where it's chosen. */
    @Test
    void resolvesValuesPassedDownManyWrappers() throws Exception {
        final Path wrapper = compile("deep", "org/acme/deep/Layers.java", DEEP_WRAPPER, null);
        final Path app = compile("deepapp", "org/acme/app/App.java", DEEP_CALLER, wrapper);
        final Bom bom;
        try (JarCache jars = new JarCache()) {
            final ArtifactCoordinates deep = coords("org.acme/deep/1.0");
            final Analysis a = read(jars, Map.of(deep, wrapper, coords("org.acme/deepapp/1.0"), app));
            bom = bom(a.scan(new BytecodeScanner(Specs.load()), wrapper, deep, jars));
        }
        final Component digest = bom.getComponents().stream()
                .filter(c -> c.getName().replace("-", "").equalsIgnoreCase("SHA3256"))
                .findFirst()
                .orElseThrow(() -> new AssertionError(names(bom)));
        assertEquals("org.acme/deepapp/1.0/org/acme/app/App.java", digest.getEvidence().getOccurrences().get(0).getLocation());
    }

    private static final String DEEP_OBJECT = """
            package org.acme.objects;

            import javax.crypto.KeyGenerator;

            public class Keys {
                public void run() throws Exception {
                    KeyGenerator kg = KeyGenerator.getInstance("AES");
                    h1(kg);
                }

                private void h1(KeyGenerator kg) { h2(kg); }
                private void h2(KeyGenerator kg) { h3(kg); }
                private void h3(KeyGenerator kg) { h4(kg); }
                private void h4(KeyGenerator kg) { h5(kg); }
                private void h5(KeyGenerator kg) { h6(kg); }
                private void h6(KeyGenerator kg) { kg.init(192); }

                // recursion on the path ends
                private void loop(KeyGenerator kg, int n) { if (n > 0) { loop(kg, n - 1); } }
            }
            """;

    /** An object passed through any number of helpers, here 6, keeps the calls made on it. */
    @Test
    void followsObjectsThroughManyHelpers() throws Exception {
        final Path jar = compile("objects", "org/acme/objects/Keys.java", DEEP_OBJECT, null);
        final Bom bom;
        try (JarCache jars = new JarCache()) {
            bom = bom(new BytecodeScanner(Specs.load()).scan(jar, coords("org.acme/objects/1.0"), List.of(), jars, null));
        }
        final List<String> names = names(bom);
        assertTrue(names.stream().anyMatch(n -> n.startsWith("AES-192")), names.toString());
    }

    private static final String NAMES = """
            package org.acme.names;

            public final class Names {
                public static String javaName(String alg) {
                    switch (alg) {
                        case "RS256": return "SHA256withRSA";
                        case "ES256": return "SHA256withECDSA";
                        default: throw new IllegalArgumentException(alg);
                    }
                }
            }
            """;

    private static final String NAMES_CALLER = """
            package org.acme.verify;

            import java.security.Signature;
            import org.acme.names.Names;

            public class Verifier {
                Signature signature(String alg) throws Exception {
                    return Signature.getInstance(Names.javaName(alg));
                }

                public void run() throws Exception {
                    signature("RS256");
                }
            }
            """;

    /**
     * A mapping in another JAR, a static method switching on its parameter, returns its constants
     * to a caller there, selected by the caller's parameter, so reported where that's chosen, as
     * what the constant chosen there maps to.
     */
    @Test
    void followsReturnedValuesIntoOtherJars() throws Exception {
        final Path names = compile("names", "org/acme/names/Names.java", NAMES, null);
        final Path verifier = compile("verify", "org/acme/verify/Verifier.java", NAMES_CALLER, names);
        final Bom bom;
        final DemandCallIndex callers;
        try (JarCache jars = new JarCache()) {
            final ArtifactCoordinates verify = coords("org.acme/verify/1.0");
            final Analysis a = read(jars, Map.of(coords("org.acme/names/1.0"), names, verify, verifier));
            callers = a.callers();
            bom = bom(a.scan(new BytecodeScanner(Specs.load()), verifier, verify, jars));
        }
        final List<String> found = names(bom);
        final String run = "org.acme/verify/1.0/org/acme/verify/Verifier.java:12";
        assertTrue(found.stream().anyMatch(n -> n.contains("RSA") && n.endsWith(run)), found.toString());
        assertTrue(found.stream().noneMatch(n -> n.endsWith("Verifier.java:8")), found.toString());
        // evaluated on the caller's "RS256": not the other algorithm the mapping may return
        assertTrue(found.stream().noneMatch(n -> n.contains("ECDSA")), found.toString());
        assertEquals(1, callers.methodsSummarized());
    }

    private static final String ENUM_MAPPING = """
            package org.acme.jws;

            import javax.crypto.Mac;

            public class Signer {
                public enum Alg { HS256, HS384, HS512 }

                static String javaName(Alg alg) {
                    switch (alg) {
                        case HS256: return "HmacSHA256";
                        case HS384: return "HmacSHA384";
                        case HS512: return "HmacSHA512";
                        default: throw new IllegalArgumentException();
                    }
                }

                public static byte[] sign(byte[] data, Alg alg) throws Exception {
                    Mac mac = Mac.getInstance(javaName(alg));
                    return mac.doFinal(data);
                }

                public byte[] hs384(byte[] data) throws Exception {
                    return sign(data, Alg.HS384);
                }
            }
            """;

    /**
     * An enum's {@code switch} mapping the constant a caller passes is evaluated on it: the
     * caller gets only what its constant maps to.
     */
    @Test
    void evaluatesEnumSwitchesOnCallersConstants() throws Exception {
        final Path jar = compile("jws", "org/acme/jws/Signer.java", ENUM_MAPPING, null);
        final Bom bom;
        try (JarCache jars = new JarCache()) {
            final ArtifactCoordinates c = coords("org.acme/jws/1.0");
            final Analysis a = read(jars, Map.of(c, jar));
            bom = bom(a.scan(new BytecodeScanner(Specs.load()), jar, c, jars));
        }
        final List<String> found = names(bom);
        assertTrue(found.stream().anyMatch(n -> n.contains("384") && n.endsWith("Signer.java:23")), found.toString());
        assertTrue(found.stream().noneMatch(n -> n.contains("256") || n.contains("512")), found.toString());
    }

    private static final String FIELD_MAPPING = """
            package org.acme.mac;

            import javax.crypto.Mac;

            public class MacVerifier {
                private final String alg;

                public MacVerifier(String alg) {
                    this.alg = alg;
                }

                static String javaName(String alg) {
                    switch (alg) {
                        case "HS256": return "HmacSHA256";
                        case "HS384": return "HmacSHA384";
                        default: throw new IllegalArgumentException(alg);
                    }
                }

                static byte[] mac(byte[] data, String alg) throws Exception {
                    return Mac.getInstance(javaName(alg)).doFinal(data);
                }

                public byte[] sign(byte[] data) throws Exception {
                    return mac(data, alg);
                }

                public static MacVerifier hs384() {
                    return new MacVerifier("HS384");
                }
            }
            """;

    /**
     * A name stored by a constructor and passed on by another method is evaluated on what the
     * constructor's caller passes.
     */
    @Test
    void evaluatesMappingsOfFieldsOnConstructorsConstants() throws Exception {
        final Path jar = compile("mac", "org/acme/mac/MacVerifier.java", FIELD_MAPPING, null);
        final Bom bom;
        try (JarCache jars = new JarCache()) {
            final ArtifactCoordinates c = coords("org.acme/mac/1.0");
            final Analysis a = read(jars, Map.of(c, jar));
            bom = bom(a.scan(new BytecodeScanner(Specs.load()), jar, c, jars));
        }
        final List<String> found = names(bom);
        assertTrue(found.stream().anyMatch(n -> n.contains("384") && n.endsWith("MacVerifier.java:29")), found.toString());
        assertTrue(found.stream().noneMatch(n -> n.contains("256")), found.toString());
    }

    private static final String CYCLE_STUB = """
            package org.acme.app;

            public final class B {
                public static String g(String s) { return s; }
            }
            """;

    private static final String CYCLE_LIB = """
            package org.acme.lib;

            import org.acme.app.B;

            public final class A {
                public static String f(String s) { return B.g(s.substring(1)); }
            }
            """;

    private static final String CYCLE_APP = """
            package org.acme.app;

            import java.security.MessageDigest;
            import org.acme.lib.A;

            public final class B {
                public static String g(String s) { return s.isEmpty() ? "SHA-256" : A.f(s); }

                public void run() throws Exception {
                    MessageDigest.getInstance(A.f("xy"));
                }
            }
            """;

    /**
     * Methods whose summaries depend on each other across JARs get them, their values reaching
     * their fixpoint together, and asking ends.
     */
    @Test
    void returnedValuesInCyclesAcrossJarsAreSummarized() throws Exception {
        final Path stub = compile("stub", "org/acme/app/B.java", CYCLE_STUB, null);
        final Path lib = compile("cyclelib", "org/acme/lib/A.java", CYCLE_LIB, stub);
        final Path app = compile("cycleapp", "org/acme/app/B.java", CYCLE_APP, lib);
        final Bom bom;
        try (JarCache jars = new JarCache()) {
            final ArtifactCoordinates c = coords("org.acme/cycleapp/1.0");
            final Analysis a = read(jars, Map.of(coords("org.acme/cyclelib/1.0"), lib, c, app));
            bom = bom(a.scan(new BytecodeScanner(Specs.load()), app, c, jars));
            assertEquals(2, a.callers().methodsSummarized());
        }
        final List<String> found = names(bom);
        assertTrue(found.stream().anyMatch(n -> n.contains("SHA-256")), found.toString());
    }

    /**
     * Questions asked from two threads at once, about the same methods across JARs, get the
     * answers one thread asking alone gets.
     */
    @Test
    void questionsFromTwoThreadsGetTheSameAnswers() throws Exception {
        final Path stub = compile("stub2", "org/acme/app/B.java", CYCLE_STUB, null);
        final Path lib = compile("cyclelib2", "org/acme/lib/A.java", CYCLE_LIB, stub);
        final Path app = compile("cycleapp2", "org/acme/app/B.java", CYCLE_APP, lib);
        final Path names = compile("names2", "org/acme/names/Names.java", NAMES, null);
        final Path verifier = compile("verify2", "org/acme/verify/Verifier.java", NAMES_CALLER, names);
        final ArtifactCoordinates c = coords("org.acme/cycleapp/1.0");
        final ArtifactCoordinates v = coords("org.acme/verify/1.0");
        final Map<ArtifactCoordinates, Path> artifacts = Map.of(coords("org.acme/cyclelib/1.0"), lib, c, app,
                coords("org.acme/names/1.0"), names, v, verifier);
        try (JarCache jars = new JarCache()) {
            final Analysis alone = read(jars, artifacts);
            final List<String> expected = new ArrayList<>(
                    names(bom(alone.scan(new BytecodeScanner(Specs.load()), app, c, jars))));
            expected.addAll(names(bom(alone.scan(new BytecodeScanner(Specs.load()), verifier, v, jars))));
            for (int run = 0; run < 5; run++) {
                final Analysis shared = read(jars, artifacts);
                final List<List<String>> found = Collections.synchronizedList(new ArrayList<>());
                final List<Throwable> failed = Collections.synchronizedList(new ArrayList<>());
                final List<Thread> threads = new ArrayList<>();
                for (int t = 0; t < 2; t++) {
                    threads.add(new Thread(() -> {
                        try {
                            final List<String> n = new ArrayList<>(
                                    names(bom(shared.scan(new BytecodeScanner(Specs.load()), app, c, jars))));
                            n.addAll(names(bom(shared.scan(new BytecodeScanner(Specs.load()), verifier, v, jars))));
                            found.add(n);
                        } catch (Throwable e) {
                            failed.add(e);
                        }
                    }));
                }
                threads.forEach(Thread::start);
                for (Thread t : threads) {
                    t.join();
                }
                assertEquals(List.of(), failed);
                assertEquals(List.of(expected, expected), found);
            }
        }
    }

    private static final String SERVICE = """
            package org.acme.spi;

            import javax.crypto.Cipher;

            public interface CryptoService {
                Cipher cipher(String transformation) throws Exception;

                static CryptoService get() {
                    return new DefaultCryptoService();
                }
            }

            class DefaultCryptoService implements CryptoService {
                @Override
                public Cipher cipher(String transformation) throws Exception {
                    return Cipher.getInstance(transformation);
                }
            }
            """;

    private static final String SPI_CALLER = """
            package org.acme.client;

            import org.acme.spi.CryptoService;

            public class Client {
                public void run(CryptoService injected) throws Exception {
                    CryptoService.get().cipher("ChaCha20-Poly1305");
                    injected.cipher("AES/CBC/PKCS5Padding");
                }
            }
            """;

    @Test
    void resolvesValuesPassedThroughInterfaces() throws Exception {
        final Path spi = compile("spi", "org/acme/spi/CryptoService.java", SERVICE, null);
        final Path client = compile("client", "org/acme/client/Client.java", SPI_CALLER, spi);
        final BytecodeScanner scanner = new BytecodeScanner(Specs.load());
        final Bom bom;
        try (JarCache jars = new JarCache()) {
            final Analysis a = read(jars, Map.of(coords("org.acme/spi/1.0"), spi, coords("org.acme/client/1.0"), client));
            bom = bom(a.scan(scanner, spi, coords("org.acme/spi/1.0"), jars));
        }
        final Map<Integer, String> byLine = new TreeMap<>();
        for (Component c : bom.getComponents()) {
            for (Occurrence o : c.getEvidence().getOccurrences()) {
                if (o.getLocation().startsWith("org.acme/client/1.0/")) {
                    byLine.merge(o.getLine(), c.getName(), (a, b) -> a + ", " + b);
                }
            }
        }
        // both calls go through CryptoService.cipher and dispatch to DefaultCryptoService.cipher
        assertTrue(byLine.getOrDefault(7, "").contains("ChaCha20"), byLine.toString());
        assertTrue(byLine.getOrDefault(8, "").contains("AES"), byLine.toString());
    }

    /** Asset names with their occurrences, for comparing CBOMs. */
    @Test
    void readingFillsTheCallGraph() throws Exception {
        final Path jar = compile("org/acme/sample/Sample.java", SOURCE);
        final BytecodeScanner scanner = new BytecodeScanner(Specs.load());
        try (JarCache jars = new JarCache()) {
            final Set<String> classes = new HashSet<>(jars.classNames(jar));
            final Hierarchy hierarchy = new Hierarchy();
            final CallGraph graph = new CallGraph(classes, hierarchy);
            scanner.read(jar, coords("org.acme/sample/1.0"), jars, hierarchy, graph);
            graph.finish();
            assertEquals(2, graph.methodCount()); // <init> and run
            final int init = graph.method("org/acme/sample/Sample.<init>()V");
            assertTrue(init >= 0);
            // everything Sample calls is in the JDK
            assertEquals(0, graph.edgeCount());
        }
    }

    private static final String DIGEST_NEW = """
            package org.acme.hash;

            import java.util.function.Supplier;
            import org.bouncycastle.crypto.Digest;
            import org.bouncycastle.crypto.digests.SHA256Digest;

            public class Digests {
                Supplier<Digest> direct() { return () -> new SHA256Digest(); }
            }
            """;

    private static final String DIGEST_REF = DIGEST_NEW.replace("() -> new SHA256Digest()", "SHA256Digest::new");

    @Test
    void detectsCryptoApisUsedAsMethodReferences() throws Exception {
        final Path classpath = Path.of(System.getProperty("java.class.path"));
        final List<String> direct = names(
                scanWithCallers(compile("direct", "org/acme/hash/Digests.java", DIGEST_NEW, classpath)));
        final List<String> ref = names(scanWithCallers(compile("ref", "org/acme/hash/Digests.java", DIGEST_REF, classpath)));
        assertEquals(1, direct.size(), direct.toString());
        // the same asset at the same location, whether constructed in a lambda or referenced
        assertEquals(direct, ref);
    }

    static List<String> names(Bom bom) {
        final List<String> result = new ArrayList<>();
        for (Component c : bom.getComponents()) {
            for (Occurrence o : c.getEvidence().getOccurrences()) {
                result.add(c.getName() + " @ " + o.getLocation() + ":" + o.getLine());
            }
        }
        result.sort(null);
        return result;
    }

    private static final String FIELD_FROM_CONSTRUCTOR = """
            package org.acme.hash;

            import java.security.MessageDigest;

            public class Hasher {
                private final String algorithm;

                public Hasher(String algorithm) {
                    this.algorithm = algorithm;
                }

                public byte[] hash(String text) throws Exception {
                    return MessageDigest.getInstance(algorithm).digest(text.getBytes());
                }
            }
            """;

    private static final String FIELD_FACTORY = """
            package org.acme.hash;

            public class HasherFactory {
                public Hasher create() {
                    return new Hasher("SHA-512");
                }

                public static byte[] run() throws Exception {
                    return new Hasher("SHA-256").hash("MD5");
                }
            }
            """;

    /**
     * A value a constructor stores in a field, as Keycloak's {@code Pbkdf2PasswordHashProvider}
     * keeps its algorithm, resolves from the constructor's callers, not from the callers of the
     * method reading the field ({@code "MD5"} is the text hashed). Read on {@code this}, it's the
     * value of the objects the method is called on: {@code hash} is called on the SHA-256 object
     * only; the SHA-512 one {@code create} returns is called on by no analyzed code.
     */
    @Test
    void resolvesFieldsSetFromConstructorParameters() throws Exception {
        final Bom bom = scanWithCallers(jar("field", Map.of("Hasher", FIELD_FROM_CONSTRUCTOR, "HasherFactory", FIELD_FACTORY)));
        final Map<String, Component> byName = new TreeMap<>();
        bom.getComponents().forEach(c -> byName.put(c.getName(), c));
        assertEquals(Set.of("SHA-256"), byName.keySet());
        // located where the value is chosen, as for parameters
        final Set<Integer> lines = new HashSet<>();
        byName.values().forEach(c -> c.getEvidence().getOccurrences().forEach(o -> lines.add(o.getLine())));
        assertEquals(Set.of(9), lines);
    }

    private static final String PASS_ON = """
            package org.acme.hash;

            import java.security.MessageDigest;

            public class Keyed {
                private final String algorithm;

                public Keyed(String algorithm) {
                    this.algorithm = algorithm;
                }

                public MessageDigest digest() throws Exception {
                    return Digests.get(algorithm);
                }

                public static MessageDigest sha384() throws Exception {
                    return new Keyed("SHA-384").digest();
                }
            }
            """;

    private static final String DIGESTS = """
            package org.acme.hash;

            import java.security.MessageDigest;

            public class Digests {
                public static MessageDigest get(String name) throws Exception {
                    return MessageDigest.getInstance(name);
                }
            }
            """;

    /**
     * A field passed on to a method calling the API, as Keycloak's {@code Pbkdf2PasswordHashProvider}
     * passes its algorithm to {@code CryptoProvider.getSecretKeyFact}: the walk up the callers goes on
     * to the callers of the constructor that stored it.
     */
    @Test
    void resolvesFieldsPassedOn() throws Exception {
        final Bom bom = scanWithCallers(jar("pass-on", Map.of("Keyed", PASS_ON, "Digests", DIGESTS)));
        final Component digest = bom.getComponents().stream().filter(c -> c.getName().equals("SHA-384")).findFirst()
                .orElseThrow(() -> new AssertionError(bom.getComponents().stream().map(Component::getName).toList()));
        final Occurrence o = digest.getEvidence().getOccurrences().get(0);
        assertEquals("org.acme/hash/1.0/org/acme/hash/Keyed.java", o.getLocation());
        assertEquals(17, o.getLine());
    }

    private Path jar(String name, Map<String, String> sources) throws IOException {
        return jar(tmp, name, sources);
    }

    /** Compiles classes of {@code org.acme.hash} into a JAR, in {@code tmp}. */
    static Path jar(Path tmp, String name, Map<String, String> sources) throws IOException {
        final Path src = tmp.resolve(name + "-src/org/acme/hash");
        Files.createDirectories(src);
        final List<String> files = new ArrayList<>(List.of("-g", "-d", tmp.resolve(name + "-classes").toString()));
        Files.createDirectories(tmp.resolve(name + "-classes"));
        for (Map.Entry<String, String> e : sources.entrySet()) {
            Files.writeString(src.resolve(e.getKey() + ".java"), e.getValue());
            files.add(src.resolve(e.getKey() + ".java").toString());
        }
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, files.toArray(String[]::new)));
        final Path jar = tmp.resolve(name + ".jar");
        try (JarOutputStream out = new JarOutputStream(Files.newOutputStream(jar))) {
            for (String c : new TreeSet<>(sources.keySet())) {
                out.putNextEntry(new JarEntry("org/acme/hash/" + c + ".class"));
                out.write(Files.readAllBytes(tmp.resolve(name + "-classes/org/acme/hash/" + c + ".class")));
                out.closeEntry();
            }
        }
        return jar;
    }

    /** Scans a JAR, resolving values passed in from its own callers. */
    static Bom scanWithCallers(Path jar) {
        final BytecodeScanner scanner = new BytecodeScanner(Specs.load());
        try (JarCache jars = new JarCache()) {
            final ArtifactCoordinates c = coords("org.acme/hash/1.0");
            return bom(read(jars, Map.of(c, jar)).scan(scanner, jar, c, jars));
        }
    }

    /**
     * JARs read into a class table and call graph, as phase A reads them.
     *
     * @param hierarchy the class table
     * @param callers resolves values passed in from callers, interpreting them on demand
     */
    private record Analysis(Hierarchy hierarchy, DemandCallIndex callers) {

        Types types(ArtifactCoordinates c) {
            return Types.of(hierarchy.view(List.of(c.path())));
        }

        ArtifactScan scan(BytecodeScanner scanner, Path jar, ArtifactCoordinates c, JarCache jars) {
            return scanner.scan(jar, c, types(c), jars, callers, null);
        }
    }

    /** Reads JARs into a class table and call graph, in the order of their coordinates. */
    private static Analysis read(JarCache jars, Map<ArtifactCoordinates, Path> artifacts) {
        final List<ArtifactCoordinates> order = artifacts.keySet().stream()
                .sorted(Comparator.comparing(ArtifactCoordinates::path)).toList();
        final Hierarchy hierarchy = new Hierarchy(order.stream().map(ArtifactCoordinates::path).toList());
        final Set<String> classes = new HashSet<>();
        order.forEach(c -> classes.addAll(jars.classNames(artifacts.get(c))));
        final CallGraph graph = new CallGraph(classes, hierarchy);
        final BytecodeScanner reader = new BytecodeScanner(Specs.load());
        final Map<String, DemandCallIndex.Source> sources = new HashMap<>();
        for (ArtifactCoordinates c : order) {
            reader.read(artifacts.get(c), c, jars, hierarchy, graph);
            sources.put(c.path(), new DemandCallIndex.Source(c, artifacts.get(c)));
        }
        graph.finish();
        return new Analysis(hierarchy, new DemandCallIndex(classes, hierarchy, graph, sources, jars));
    }

    private Path compile(String path, String source) throws IOException {
        return compile("sample", path, source, null);
    }

    private Path compile(String name, String path, String source, Path classpath) throws IOException {
        final Path src = tmp.resolve(name + "-src").resolve(path);
        Files.createDirectories(src.getParent());
        Files.writeString(src, source);
        final Path classes = Files.createDirectories(tmp.resolve(name + "-classes"));
        final JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
        final List<String> args = new ArrayList<>(List.of("-g", "-proc:none", "-d", classes.toString()));
        if (classpath != null) {
            args.addAll(List.of("-cp", classpath.toString()));
        }
        args.add(src.toString());
        assertEquals(0, javac.run(null, null, null, args.toArray(String[]::new)));
        final Path jar = tmp.resolve(name + ".jar");
        try (OutputStream out = Files.newOutputStream(jar);
                JarOutputStream jos = new JarOutputStream(out);
                Stream<Path> files = Files.walk(classes)) {
            for (Path f : files.filter(Files::isRegularFile).toList()) {
                jos.putNextEntry(new JarEntry(classes.relativize(f).toString().replace('\\', '/')));
                jos.write(Files.readAllBytes(f));
                jos.closeEntry();
            }
        }
        return jar;
    }

    /** Coordinates of a test JAR from its path, {@code g/a/v}. */
    static ArtifactCoordinates coords(String path) {
        final String[] p = path.split("/");
        return ArtifactCoordinates.jar(p[0], p[1], p[2]);
    }

    /**
     * Keys are their algorithm's: a key pair generator for EC initialized with a curve gives one
     * key, for the curve's algorithm, and an Ed25519 key with equal type and size is another.
     */
    @Test
    void keysAreTheirAlgorithms() throws Exception {
        final String source = """
                package org.acme.hash;

                import java.security.KeyPairGenerator;
                import java.security.spec.ECGenParameterSpec;

                public class Keys {
                    static void ec() throws Exception {
                        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
                        g.initialize(new ECGenParameterSpec("secp256r1"));
                        g.generateKeyPair();
                    }

                    static void ed() throws Exception {
                        KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
                    }
                }
                """;
        final Bom bom = scanWithCallers(jar("keys", Map.of("Keys", source)));
        final Map<String, String> algorithms = new HashMap<>();
        for (Component c : bom.getComponents()) {
            if (c.getCryptoProperties().getAlgorithmProperties() != null) {
                algorithms.put(c.getBomRef(), c.getName());
            }
        }
        final Map<String, String> keyFor = new TreeMap<>();
        for (Component c : bom.getComponents()) {
            final RelatedCryptoMaterialProperties m = c.getCryptoProperties().getRelatedCryptoMaterialProperties();
            if (m != null) {
                assertEquals(1, m.getRelatedCryptographicAssets().size(), c.getName());
                keyFor.put(c.getName(), algorithms.get(m.getRelatedCryptographicAssets().get(0).getRef()));
            }
        }
        // a key pair generator gives a public and a private key
        assertEquals(Map.of("public-key@EC-secp256r1", "EC-secp256r1", "private-key@EC-secp256r1", "EC-secp256r1",
                "public-key@Ed25519", "Ed25519", "private-key@Ed25519", "Ed25519"), keyFor);
    }

    /**
     * A cipher's size is its key's: the key a generator initialized with a size generates, a key
     * spec's length, and a key a helper returns, are followed to the {@code Cipher.init} they're
     * passed to (BF-CBOM's micro project: AES-256-GCM and AES-256-CBC).
     */
    @Test
    void aCiphersSizeIsItsKeys() throws Exception {
        final String source = """
                package org.acme.hash;

                import javax.crypto.Cipher;
                import javax.crypto.KeyGenerator;
                import javax.crypto.SecretKey;
                import javax.crypto.spec.SecretKeySpec;

                public class Sizes {
                    private byte[] payload;

                    static void generated() throws Exception {
                        KeyGenerator kg = KeyGenerator.getInstance("AES");
                        kg.init(256);
                        SecretKey key = kg.generateKey();
                        Cipher.getInstance("AES/GCM/NoPadding").init(Cipher.ENCRYPT_MODE, key);
                    }

                    void length() throws Exception {
                        SecretKeySpec key = new SecretKeySpec(payload, 0, 128 / 8, "AES");
                        Cipher.getInstance("AES/CTR/NoPadding").init(Cipher.ENCRYPT_MODE, key);
                    }

                    private SecretKey key() {
                        return new SecretKeySpec(payload, 0, 192 / 8, "AES");
                    }

                    void helper() throws Exception {
                        Cipher.getInstance("AES/CFB/NoPadding").init(Cipher.ENCRYPT_MODE, key());
                    }
                }
                """;
        final Bom bom = scanWithCallers(jar("sizes", Map.of("Sizes", source)));
        final Set<String> names = bom.getComponents().stream().map(Component::getName)
                .collect(Collectors.toCollection(TreeSet::new));
        assertTrue(names.containsAll(List.of("AES-256-GCM", "AES-128-CTR", "AES-192-CFB")), names.toString());
        assertTrue(names.containsAll(List.of("secret-key@AES-256", "secret-key@AES-128", "secret-key@AES-192")),
                names.toString());
    }

    /**
     * A finding made from the name a caller passes to a helper creating the cipher has that
     * caller's calls on it, e.g. {@code init} with its key, whose size is the cipher's; not
     * another caller's (Jenkins' {@code Secret.getCipher}).
     */
    @Test
    void aCallersCipherHasItsCallersKey() throws Exception {
        final String source = """
                package org.acme.hash;

                import javax.crypto.Cipher;
                import javax.crypto.spec.SecretKeySpec;

                public class Helper {
                    private byte[] payload;

                    static Cipher getCipher(String algorithm) throws Exception {
                        return Cipher.getInstance(algorithm);
                    }

                    Cipher cbc() throws Exception {
                        Cipher c = getCipher("AES/CBC/PKCS5Padding");
                        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(payload, 0, 16, "AES"));
                        return c;
                    }

                    Cipher ctr() throws Exception {
                        Cipher c = getCipher("AES/CTR/NoPadding");
                        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(payload, 0, 32, "AES"));
                        return c;
                    }
                }
                """;
        final Bom bom = scanWithCallers(jar("helper", Map.of("Helper", source)));
        final Map<String, Integer> lines = new TreeMap<>();
        for (Component c : bom.getComponents()) {
            if (c.getCryptoProperties().getAlgorithmProperties() != null && c.getName().startsWith("AES-")) {
                c.getEvidence().getOccurrences().forEach(o -> lines.put(c.getName() + "@" + o.getLine(), o.getLine()));
            }
        }
        // each at its caller's line, with its caller's key
        assertTrue(lines.containsKey("AES-128-CBC-PKCS5@14"), lines.toString());
        assertTrue(lines.containsKey("AES-256-CTR@20"), lines.toString());
        assertTrue(lines.keySet().stream().noneMatch(n -> n.startsWith("AES-256-CBC") || n.startsWith("AES-128-CTR")),
                lines.toString());
    }

    /**
     * Sizes a key may not have aren't stated: a generator initialized again between its keys gives
     * their ciphers no size, as links ignore call order; a key that's one of several, a getter's
     * own or a setter's, or one a helper chooses, gives one finding per key, each with its size.
     */
    @Test
    void aCipherHasNoSizeItsKeyMayNotHave() throws Exception {
        final String source = """
                package org.acme.hash;

                import javax.crypto.Cipher;
                import javax.crypto.KeyGenerator;
                import javax.crypto.SecretKey;
                import javax.crypto.spec.SecretKeySpec;

                public class Unsure {
                    private byte[] payload;
                    private SecretKey key;

                    static void reinitialized() throws Exception {
                        KeyGenerator kg = KeyGenerator.getInstance("AES");
                        kg.init(128);
                        SecretKey first = kg.generateKey();
                        kg.init(256);
                        SecretKey second = kg.generateKey();
                        Cipher.getInstance("AES/CBC/NoPadding").init(Cipher.ENCRYPT_MODE, first);
                        Cipher.getInstance("AES/CTR/NoPadding").init(Cipher.ENCRYPT_MODE, second);
                    }

                    void setKey(SecretKey key) {
                        this.key = key;
                    }

                    private SecretKey getKey() {
                        if (key == null) {
                            key = new SecretKeySpec(payload, 0, 16, "AES");
                        }
                        return key;
                    }

                    void replaced() throws Exception {
                        Cipher.getInstance("AES/GCM/NoPadding").init(Cipher.ENCRYPT_MODE, getKey());
                    }

                    static void configure(Unsure u, byte[] bytes) {
                        u.setKey(new SecretKeySpec(bytes, 0, 32, "AES"));
                    }

                    static SecretKey either(byte[] bytes, boolean big) {
                        return big ? new SecretKeySpec(bytes, 0, 24, "AES") : new SecretKeySpec(bytes, 0, 16, "AES");
                    }

                    static void chosen(byte[] bytes, boolean big) throws Exception {
                        Cipher.getInstance("AES/OFB/NoPadding").init(Cipher.ENCRYPT_MODE, either(bytes, big));
                    }
                }
                """;
        final Bom bom = scanWithCallers(jar("unsure", Map.of("Unsure", source)));
        final Set<String> names = bom.getComponents().stream().map(Component::getName)
                .collect(Collectors.toCollection(TreeSet::new));
        // the CBC cipher's key is the first, 128 bits, the CTR cipher's the second, 256 bits
        assertTrue(names.stream().noneMatch(n -> n.startsWith("AES-256-CBC") || n.startsWith("AES-128-CTR")), names.toString());
        // the GCM cipher's key is the getter's own, 128 bits, or the setter's, 256 bits
        assertTrue(names.containsAll(List.of("AES-128-GCM", "AES-256-GCM")), names.toString());
        // the OFB cipher's key is the helper's 192 or 128 bits
        assertTrue(names.containsAll(List.of("AES-192-OFB", "AES-128-OFB")), names.toString());
        assertTrue(!names.contains("AES-GCM") && !names.contains("AES-OFB"), names.toString());
    }

    /**
     * A secret key factory's key carries its key spec's length to the cipher it's passed to:
     * {@code generateSecret}, which has a spec, creates the key and links the spec, so no
     * {@code returnsReceiver} is needed, unlike {@code KeyGenerator#generateKey()}.
     */
    @Test
    void aFactorysSecretHasItsSpecsSize() throws Exception {
        final String source = """
                package org.acme.hash;

                import javax.crypto.Cipher;
                import javax.crypto.SecretKey;
                import javax.crypto.SecretKeyFactory;
                import javax.crypto.spec.PBEKeySpec;

                public class Pbe {
                    static void encrypt(char[] password, byte[] salt) throws Exception {
                        SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
                        SecretKey key = f.generateSecret(new PBEKeySpec(password, salt, 10000, 256));
                        Cipher.getInstance("AES/GCM/NoPadding").init(Cipher.ENCRYPT_MODE, key);
                    }
                }
                """;
        final Bom bom = scanWithCallers(jar("pbe", Map.of("Pbe", source)));
        final Set<String> names = bom.getComponents().stream().map(Component::getName)
                .collect(Collectors.toCollection(TreeSet::new));
        assertTrue(names.contains("AES-256-GCM"), names.toString());
    }

    /**
     * A random bit generator is reported under the name the code gives it, or DRBG where it gives
     * none and the platform chooses, as the reference CBOM's randomness decision says.
     */
    @Test
    void reportsRandomGenerators() throws Exception {
        final String source = """
                package org.acme.hash;

                import java.security.SecureRandom;

                public class Random {
                    static void all() throws Exception {
                        new SecureRandom().nextInt();
                        new SecureRandom(new byte[8]).nextInt();
                        SecureRandom.getInstance("SHA1PRNG").nextInt();
                        SecureRandom.getInstance("DEFAULT", "BCFIPS").nextInt();
                        SecureRandom.getInstanceStrong().nextInt();
                    }
                }
                """;
        final Bom bom = scanWithCallers(jar("random", Map.of("Random", source)));
        final Map<Integer, String> byLine = new TreeMap<>();
        for (Component c : bom.getComponents()) {
            assertEquals(Primitive.DRBG, c.getCryptoProperties().getAlgorithmProperties().getPrimitive(), c.getName());
            c.getEvidence().getOccurrences().forEach(o -> byLine.put(o.getLine(), c.getName()));
        }
        assertEquals(Map.of(7, "DRBG", 8, "DRBG", 9, "SHA1PRNG", 10, "DEFAULT", 11, "DRBG"), byLine);
    }

    /** A scan's assets as a CycloneDX BOM, as the CBOM writes them. */
    static Bom bom(ArtifactScan scan) {
        return CbomWriter.toBom(CryptoInventory.builder().addAssets(scan.assets()).build(), c -> List.of(), null);
    }
}
