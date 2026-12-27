package io.github.aloubyansky.cryptid.detection;

import java.util.List;

import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.ObjectKind;

/**
 * An object of a finding: a cipher, a key, a key factory, as the code creates and uses it.
 *
 * @param id where it's created
 * @param kind what it is, or {@code null} if no specified API creates it: it's known by the calls
 *        on it only, e.g. an {@code SSLParameters}
 * @param type for a product, its CycloneDX material type, e.g. {@code private-key}; {@code null}
 *        otherwise, where its creating event says
 * @param events the calls creating it and those made on it, the creating ones first; none for a
 *        product without a site of its own
 * @param links the other objects its events relate it to
 */
public record CryptoObject(ObjectId id, ObjectKind kind, String type, List<CryptoEvent> events, List<Link> links) {

    /** What an object is to the one linking it. */
    public enum LinkKind {
        /** A key or material the object works with, e.g. the key given to {@code init}. */
        USES,
        /** An algorithm the object is built on or with, e.g. a mode's engine, a signer's digest. */
        PART,
        /** Parameters saying more about the object, e.g. a curve. */
        DESCRIBED_BY,
        /** What the object creates when called, e.g. a key factory's key, or comes with. */
        MAKES
    }

    /**
     * A link to another object. The links and the event of one call belong together: they're one use
     * of the object, e.g. a mode, a key and an IV given to one {@code init}.
     *
     * @param kind what the other object is to this one
     * @param to the object it is one of, by identity; several where the code chooses among them
     * @param at the call making the link
     * @param argument the position of the argument the object is given as, or {@code -1} for one made
     */
    public record Link(LinkKind kind, List<ObjectId> to, DetectionSite at, int argument) {
    }
}
