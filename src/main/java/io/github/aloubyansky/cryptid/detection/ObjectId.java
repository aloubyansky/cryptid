package io.github.aloubyansky.cryptid.detection;

import io.github.aloubyansky.cryptid.bytecode.CallChain;

/**
 * What identifies a crypto object of a finding: where the code creates it, not what it is.
 *
 * @param method the id of the method creating it, in the finding's {@code MethodSource}
 * @param origin the id of the site creating it, within the method
 * @param path the calls followed into the method: the same site reached by two calls of a helper
 *        creates two objects
 * @param product {@code 0} for the object the site creates; from {@code 1} for what comes with it
 *        without a site of its own, e.g. a key pair generator's two keys, or the IV that parameters
 *        hold
 */
public record ObjectId(int method, int origin, CallChain path, int product) {

    /**
     * What comes with the object.
     *
     * @param n its number, from {@code 1}
     * @return its identity
     */
    ObjectId product(int n) {
        return new ObjectId(method, origin, path, n);
    }
}
