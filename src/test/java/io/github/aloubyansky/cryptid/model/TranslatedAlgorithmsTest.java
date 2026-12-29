package io.github.aloubyansky.cryptid.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import javax.net.ssl.SSLContext;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import io.github.aloubyansky.cryptid.CryptoAssetProperties;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.Mode;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.Primitive;
import io.github.aloubyansky.cryptid.model.AlgorithmDescription.Match;
import io.github.aloubyansky.cryptid.model.AlgorithmQuery.Parameter;
import io.github.aloubyansky.cryptid.model.AlgorithmQuery.Part;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.ApiSpec;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.Arg;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.ObjectKind;
import io.github.aloubyansky.cryptid.spec.RegistryNames;

/** What algorithms are, asked one at a time by the API and the name. */
class TranslatedAlgorithmsTest {

    private static final String BC = "org.bouncycastle.crypto.";

    private static CryptoApiSpecs specs;
    private static AlgorithmCatalog catalog;

    @BeforeAll
    static void load() throws IOException, ReflectiveOperationException {
        specs = CryptoApiSpecs.load();
        catalog = new TranslatedAlgorithms(new CryptoAssetModeler(), RegistryNames.NONE);
    }

    @Test
    void aNameSaysModeAndPadding() {
        final AlgorithmDescription d = describe("javax.crypto.Cipher#getInstance(java.lang.String)", "AES/CBC/PKCS5Padding");
        assertEquals("AES-CBC-PKCS5", d.algorithm().name());
        assertEquals(Mode.CBC, properties(d).mode());
        assertEquals(CryptoAssetProperties.Padding.PKCS5, properties(d).padding());
        assertEquals(Match.KNOWN, d.match());
    }

    @Test
    void aKeysSizeIsInTheName() {
        final AlgorithmDescription d = catalog.describe(new AlgorithmQuery(
                api("javax.crypto.Cipher#getInstance(java.lang.String)"), "AES/GCM/NoPadding", 192, Map.of(), List.of()));
        assertEquals("AES-192-GCM", d.algorithm().name());
        assertEquals("192", properties(d).parameterSet());
    }

    @Test
    void noSizeIsAssumed() {
        final AlgorithmDescription d = describe("javax.crypto.Cipher#getInstance(java.lang.String)", "AES/GCM/NoPadding");
        assertEquals("AES-GCM", d.algorithm().name());
        assertEquals(null, properties(d).parameterSet());
    }

    @Test
    void theApiSaysWhatANameIsOf() {
        assertEquals(Primitive.KEY_AGREE,
                properties(describe("javax.crypto.KeyAgreement#getInstance(java.lang.String)", "DH")).primitive());
        assertEquals(Primitive.PKE,
                properties(describe("java.security.KeyFactory#getInstance(java.lang.String)", "DH")).primitive());
    }

    @Test
    void aCipherSuiteIsASetOfAlgorithms() {
        final CipherSuiteDescription tls12 = catalog.cipherSuite("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256");
        assertTrue(tls12.known());
        assertEquals("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", tls12.name());
        assertEquals(List.of("0xC0", "0x2F"), tls12.identifiers());
        // sonar-cryptography doesn't tell the ephemeral ECDHE from ECDH; the digest is the suite's, not RSA's
        assertEquals(List.of("ECDH", "AES-128-GCM", "RSA", "SHA-256"),
                tls12.algorithms().stream().map(TranslatedAlgorithmsTest::text).toList());
        // key agreement and signature aren't the suite's in TLS 1.3
        final CipherSuiteDescription tls13 = catalog.cipherSuite("TLS_AES_128_GCM_SHA256");
        assertEquals(List.of("0x13", "0x01"), tls13.identifiers());
        assertEquals(List.of("AES-128-GCM", "SHA-256"), names(tls13.algorithms()));
    }

    /** What the JDK this runs on can enable. */
    @Test
    void theJdksCipherSuitesAreKnown() throws Exception {
        final List<String> unknown = new ArrayList<>();
        for (String name : SSLContext.getDefault().getSupportedSSLParameters().getCipherSuites()) {
            if (!catalog.cipherSuite(name).known()) {
                unknown.add(name);
            }
        }
        // a signal that renegotiation is secure, sent as if it were a suite
        unknown.remove("TLS_EMPTY_RENEGOTIATION_INFO_SCSV");
        assertEquals(List.of(), unknown);
    }

    @Test
    void javasOldPrefixIsTheSameSuite() {
        final CipherSuiteDescription old = catalog.cipherSuite("SSL_RSA_WITH_3DES_EDE_CBC_SHA");
        assertTrue(old.known());
        assertEquals("SSL_RSA_WITH_3DES_EDE_CBC_SHA", old.name());
        assertEquals(catalog.cipherSuite("TLS_RSA_WITH_3DES_EDE_CBC_SHA").algorithms(), old.algorithms());
    }

    @Test
    void anUnknownCipherSuiteKeepsItsName() {
        assertEquals(new CipherSuiteDescription("TLS_NO_SUCH_SUITE", List.of(), List.of(), false),
                catalog.cipherSuite("TLS_NO_SUCH_SUITE"));
    }

    @Test
    void anUnknownNameIsKept() {
        final AlgorithmDescription digest = describe("java.security.MessageDigest#getInstance(java.lang.String)", "NoSuchHash");
        assertEquals("NoSuchHash", digest.algorithm().name());
        assertEquals(Primitive.HASH, properties(digest).primitive());
        assertEquals(Match.UNKNOWN, digest.match());
    }

    /** Names the value analysis can give an API that would reject them, e.g. from a registry of all kinds. */
    @Test
    void aNameTheApiRejectsIsAMisfit() {
        final AlgorithmDescription mac = describe("java.security.Signature#getInstance(java.lang.String)", "HmacSHA256");
        assertEquals(Match.MISFIT, mac.match());
        // says what was rejected
        assertEquals("HMAC-SHA-256", mac.algorithm().name());
        assertEquals(Match.MISFIT,
                describe("java.security.Signature#getInstance(java.lang.String)", "SHA-512").match());
        final String key = "javax.crypto.spec.SecretKeySpec#<init>(byte[], java.lang.String)";
        assertEquals(Match.MISFIT, describe(key, "RSA").match());
        assertEquals(Match.KNOWN, describe(key, "AES").match());
        assertEquals(Match.KNOWN, describe(key, "HmacSHA256").match());
    }

    /** A signature the translators don't know, registered for signatures only: no key is for it. */
    @Test
    void aSecretKeyIsForNoSignature() throws ReflectiveOperationException {
        final RegistryNames names = new RegistryNames() {
            @Override
            public Map<String, String> table(String table) {
                return Map.of();
            }

            @Override
            public boolean rejects(String type, String name) {
                return name.equals("SHA256withRSAandMGF1") && !type.equals("Signature");
            }
        };
        final AlgorithmCatalog registered = new TranslatedAlgorithms(new CryptoAssetModeler(), names);
        final ApiSpec key = api("javax.crypto.spec.SecretKeySpec#<init>(byte[], java.lang.String)");
        assertEquals(Match.MISFIT, registered.describe(new AlgorithmQuery(key, "SHA256withRSAandMGF1")).match());
        assertEquals(Match.UNKNOWN, registered.describe(new AlgorithmQuery(key, "Acme")).match());
    }

    @Test
    void aSignaturesDigestIsItsOwnAsset() {
        final AlgorithmDescription d = describe("java.security.Signature#getInstance(java.lang.String)", "SHA256withECDSA");
        assertEquals(Primitive.SIGNATURE, properties(d).primitive());
        assertEquals(List.of("SHA-256"), names(d.ownAssets()));
    }

    @Test
    void ownAssetsHaveTheirOwn() {
        assertEquals("PBKDF2-HMAC-SHA-256[HMAC-SHA-256[SHA-256]]", text(
                describe("javax.crypto.SecretKeyFactory#getInstance(java.lang.String)", "PBKDF2WithHmacSHA256")));
    }

    @Test
    void aModeAndItsEngineAreOneAlgorithm() {
        final ApiSpec gcm = api(BC + "modes.GCMBlockCipher#<init>(" + BC + "BlockCipher)");
        final AlgorithmQuery engine = new AlgorithmQuery(api(BC + "engines.AESEngine#newInstance()"), null);
        final AlgorithmDescription d = catalog.describe(
                new AlgorithmQuery(gcm, null, 256, Map.of(), List.of(new Part(gcm.args().get(0), engine))));
        assertEquals("AES-256-GCM", text(d));
        assertEquals(Match.KNOWN, d.match());
        assertEquals(Primitive.AE, properties(d).primitive());
    }

    @Test
    void partsHavePartsOfTheirOwn() {
        final ApiSpec cbc = api(BC + "modes.CBCBlockCipher#newInstance(" + BC + "BlockCipher)");
        final ApiSpec padded = api(BC + "paddings.PaddedBufferedBlockCipher#<init>(" + BC + "BlockCipher)");
        final AlgorithmQuery engine = new AlgorithmQuery(api(BC + "engines.AESEngine#newInstance()"), null);
        assertEquals("AES-CBC-PKCS7", text(catalog.describe(new AlgorithmQuery(padded, null, null, Map.of(),
                List.of(new Part(padded.args().get(0), new AlgorithmQuery(cbc, null, null, Map.of(),
                        List.of(new Part(cbc.args().get(0), engine)))))))));
    }

    @Test
    void theArgumentSaysAPartsRole() {
        final ApiSpec oaep = api(BC + "encodings.OAEPEncoding#<init>(" + BC + "AsymmetricBlockCipher, " + BC + "Digest, " + BC
                + "Digest, byte[])");
        final AlgorithmDescription d = catalog.describe(new AlgorithmQuery(oaep, null, null, Map.of(), List.of(
                new Part(oaep.args().get(0), new AlgorithmQuery(api(BC + "engines.RSAEngine#<init>()"), null)),
                new Part(oaep.args().get(1), digest("SHA256Digest")),
                new Part(oaep.args().get(2), digest("SHA1Digest")))));
        final String text = text(d);
        assertTrue(text.contains("SHA-256"), text);
        assertTrue(text.contains("SHA-1"), text);
    }

    @Test
    void parametersAreTheAlgorithms() {
        final AlgorithmDescription d = catalog.describe(new AlgorithmQuery(
                api("java.security.KeyPairGenerator#getInstance(java.lang.String)"), "EC", null,
                Map.of(Parameter.CURVE, "secp384r1"), List.of()));
        assertEquals("secp384r1", properties(d).curve());
        assertEquals("EC-secp384r1", d.algorithm().name());
    }

    /** Every API that creates an algorithm without being given a name says one the catalog can describe. */
    @Test
    void everyAlgorithmAnApiStatesIsDescribed() {
        final List<String> failed = new ArrayList<>();
        final List<String> unknown = new ArrayList<>();
        int described = 0;
        for (ApiSpec api : specs.apis()) {
            if (api.creates() != ObjectKind.ALGORITHM || api.action() == null) {
                continue;
            }
            described++;
            try {
                // one built from others, e.g. a mode, isn't known without them
                if (catalog.describe(new AlgorithmQuery(api, null)).match() != Match.KNOWN
                        && api.args().stream().noneMatch(Arg::link)) {
                    final String method = api.api().substring(0, api.api().indexOf('('));
                    unknown.add(method.substring(method.lastIndexOf('.') + 1));
                }
            } catch (RuntimeException e) {
                failed.add(api.api() + ": " + e);
            }
        }
        assertTrue(described > 300, described + " APIs");
        assertEquals(List.of(), failed);
        // null ones do nothing; what the other two create is named elsewhere: by a parameter's class, and by the builder
        assertEquals(List.of("CertPathBuilder#build", "CertPathValidator#validate", "Certificate#verify", "X509CRL#verify",
                "NullDigest#<init>", "NullEngine#<init>", "NullEngine#<init>",
                "FipsEC$DHAgreementFactory#createAgreement",
                "JcaContentSignerBuilder#build"), unknown);
    }

    private static AlgorithmQuery digest(String name) {
        return new AlgorithmQuery(specs.apis().stream()
                .filter(a -> a.api().startsWith(BC + "digests." + name + "#")).findFirst().orElseThrow(), null);
    }

    private static AlgorithmDescription describe(String api, String name) {
        return catalog.describe(new AlgorithmQuery(api(api), name));
    }

    private static ApiSpec api(String api) {
        return specs.apis().stream().filter(a -> a.api().equals(api)).findFirst()
                .orElseThrow(() -> new AssertionError("No spec of " + api));
    }

    private static CryptoAssetProperties.Algorithm properties(AlgorithmDescription d) {
        return (CryptoAssetProperties.Algorithm) d.algorithm().properties();
    }

    private static List<String> names(List<AlgorithmDescription> of) {
        return of.stream().map(d -> d.algorithm().name()).toList();
    }

    /** A description's names, an algorithm's own assets in brackets after it. */
    private static String text(AlgorithmDescription d) {
        return d.algorithm().name() + (d.ownAssets().isEmpty() ? ""
                : d.ownAssets().stream().map(TranslatedAlgorithmsTest::text).collect(Collectors.joining(", ", "[", "]")));
    }
}
