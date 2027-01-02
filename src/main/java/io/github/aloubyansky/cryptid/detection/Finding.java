package io.github.aloubyansky.cryptid.detection;

import java.util.Map;

import io.github.aloubyansky.cryptid.Limit;

/**
 * One use of cryptography in the code: a crypto object to report, with the objects linked to it,
 * directly or through others. Each is there once, however many link it. Values an object may have
 * are alternatives its events hold, and objects it may be linked to alternatives of its links.
 *
 * @param root the identity of the object to report
 * @param objects the objects by identity, in the order they were reached
 * @param shared whether a helper creates the root object for callers passing other values, too, and
 *        it isn't known which pass this finding's: what's given to the object outside the helper may
 *        be for another's
 * @param limited whether an object was followed only as far as {@link Limit#PLACES_PER_OBJECT} allows, so that some of what's
 *        done with it may be missing
 */
public record Finding(ObjectId root, Map<ObjectId, CryptoObject> objects, boolean shared, boolean limited) {
}
