package io.github.aloubyansky.cryptid.jca;

import java.util.Map;
import java.util.Set;

import io.github.aloubyansky.cryptid.CodeLocation;

/**
 * A call to a JCA engine class's {@code getInstance}, which a provider's registration serves: what
 * provider resolution needs of a use (roadmap 3b, approach 5).
 *
 * @param type the service type, e.g. {@code Cipher}
 * @param names the names the algorithm argument may be, as written, e.g. {@code AES/GCM/NoPadding}
 * @param providers the names the provider argument may be; empty if there is none, {@code ?} among
 *        them if it may be one that isn't a constant, e.g. a {@code Provider} object
 * @param at the call
 */
public record JcaUse(String type, Set<String> names, Set<String> providers, CodeLocation at) {

    /** The JCA's engine classes, the JDK's contract: internal name -> service type. */
    public static final Map<String, String> ENGINES = Map.ofEntries(
            Map.entry("java/security/AlgorithmParameterGenerator", "AlgorithmParameterGenerator"),
            Map.entry("java/security/AlgorithmParameters", "AlgorithmParameters"),
            Map.entry("java/security/KeyFactory", "KeyFactory"),
            Map.entry("java/security/KeyPairGenerator", "KeyPairGenerator"),
            Map.entry("java/security/KeyStore", "KeyStore"),
            Map.entry("java/security/MessageDigest", "MessageDigest"),
            Map.entry("java/security/SecureRandom", "SecureRandom"),
            Map.entry("java/security/Signature", "Signature"),
            Map.entry("java/security/cert/CertPathBuilder", "CertPathBuilder"),
            Map.entry("java/security/cert/CertPathValidator", "CertPathValidator"),
            Map.entry("java/security/cert/CertStore", "CertStore"),
            Map.entry("java/security/cert/CertificateFactory", "CertificateFactory"),
            Map.entry("javax/crypto/Cipher", "Cipher"),
            Map.entry("javax/crypto/KDF", "KDF"),
            Map.entry("javax/crypto/KEM", "KEM"),
            Map.entry("javax/crypto/KeyAgreement", "KeyAgreement"),
            Map.entry("javax/crypto/KeyGenerator", "KeyGenerator"),
            Map.entry("javax/crypto/Mac", "Mac"),
            Map.entry("javax/crypto/SecretKeyFactory", "SecretKeyFactory"),
            Map.entry("javax/net/ssl/KeyManagerFactory", "KeyManagerFactory"),
            Map.entry("javax/net/ssl/SSLContext", "SSLContext"),
            Map.entry("javax/net/ssl/TrustManagerFactory", "TrustManagerFactory"));
}
