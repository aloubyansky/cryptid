package io.github.aloubyansky.cryptid.detection;

import io.github.aloubyansky.cryptid.bytecode.CallChain;
import io.github.aloubyansky.cryptid.bytecode.ObjectCallResolver.CreatedObject;
import io.github.aloubyansky.cryptid.detection.CryptoCallIndex.CryptoApiCall;

/**
 * What identifies a crypto object of a finding: where the code creates it, not what it is.
 *
 * @param object where it's created
 * @param product {@code 0} for the object the site creates; from {@code 1} for what comes with it
 *        without a site of its own, e.g. a key pair generator's two keys, or the IV that parameters
 *        hold
 */
public record ObjectId(CreatedObject object, int product) {

    /** The object of a site in a call's method, as reached by a chain. */
    static ObjectId in(CryptoApiCall call, int origin, CallChain path) {
        return new ObjectId(new CreatedObject(call.call().caller(), origin, path), 0);
    }

    /** Whether a call gives this object, or constructs it. */
    boolean createdBy(CryptoApiCall call) {
        return call.call().caller() == object.method() && call.site().created() == object.origin();
    }

    /**
     * What comes with the object.
     *
     * @param n its number, from {@code 1}
     * @return its identity
     */
    ObjectId product(int n) {
        return new ObjectId(object, n);
    }
}
