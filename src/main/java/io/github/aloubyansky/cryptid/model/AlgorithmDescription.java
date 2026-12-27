package io.github.aloubyansky.cryptid.model;

import java.util.List;

/**
 * What an algorithm is.
 *
 * @param algorithm the algorithm's own content
 * @param ownAssets those of its parts that are assets of their own, e.g. a signature's digest,
 *        each with its own, e.g. the digest of the HMAC a key derivation uses
 * @param known whether the catalog knows the algorithm; if not, the content has the name the code
 *        gives, and what the API says of it
 */
public record AlgorithmDescription(AssetContent algorithm, List<AlgorithmDescription> ownAssets, boolean known) {

    /** Copies the list. */
    public AlgorithmDescription {
        ownAssets = List.copyOf(ownAssets);
    }
}
