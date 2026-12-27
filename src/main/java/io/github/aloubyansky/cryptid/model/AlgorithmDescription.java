package io.github.aloubyansky.cryptid.model;

import java.util.List;

/**
 * What an algorithm is.
 *
 * @param algorithm the algorithm's own content
 * @param ownAssets those of its parts that are assets of their own, e.g. a signature's digest,
 *        each with its own, e.g. the digest of the HMAC a key derivation uses
 * @param match how the catalog's knowledge matches what was asked
 */
public record AlgorithmDescription(AssetContent algorithm, List<AlgorithmDescription> ownAssets, Match match) {

    /** How what the catalog knows matches an API and a name. */
    public enum Match {
        /** The catalog knows the algorithm. */
        KNOWN,
        /** It doesn't: the content has the name the code gives, and what the API says of it. */
        UNKNOWN,
        /**
         * It knows the name, but as an algorithm the API doesn't create, e.g. a {@code Signature} of
         * {@code HmacSHA256}: the API would reject it at runtime, so the value analysis was imprecise.
         * The content is of the algorithm named, to say what was rejected, not to report as used.
         */
        MISFIT
    }

    /** Copies the list. */
    public AlgorithmDescription {
        ownAssets = List.copyOf(ownAssets);
    }
}
