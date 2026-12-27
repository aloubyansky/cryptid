package io.github.aloubyansky.cryptid.model;

/**
 * Says what algorithms are, in cryptid's own terms: the one door to a library that knows them.
 * It's asked for one algorithm at a time, with one value for everything: places, links between
 * objects and alternative values are the caller's. A key never goes in, only its size.
 */
public interface AlgorithmCatalog {

    /**
     * Describes an algorithm.
     *
     * @param query what the code says of it
     * @return its description, also of an algorithm the catalog doesn't know
     */
    AlgorithmDescription describe(AlgorithmQuery query);

    /**
     * Describes a cipher suite.
     *
     * @param name its name, e.g. {@code TLS_AES_128_GCM_SHA256}
     * @return its description, also of a suite the catalog doesn't know
     */
    CipherSuiteDescription cipherSuite(String name);
}
