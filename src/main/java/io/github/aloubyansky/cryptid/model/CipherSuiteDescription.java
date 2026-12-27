package io.github.aloubyansky.cryptid.model;

import java.util.List;

/**
 * What a cipher suite is: a named set of algorithms a TLS connection uses together, e.g. {@code
 * TLS_AES_128_GCM_SHA256}. It's no asset of its own: the protocol enabling it lists it, and it
 * refers to its algorithms, which are assets.
 *
 * @param name the name the code gives, also if the catalog doesn't know it
 * @param identifiers the bytes identifying it in TLS, e.g. {@code 0x13} and {@code 0x01}; empty if
 *        not known
 * @param algorithms what its name stands for; empty if not known
 * @param known whether the catalog knows it
 */
public record CipherSuiteDescription(String name, List<String> identifiers, List<AlgorithmDescription> algorithms,
        boolean known) {

    /** Copies the lists. */
    public CipherSuiteDescription {
        identifiers = List.copyOf(identifiers);
        algorithms = List.copyOf(algorithms);
    }
}
