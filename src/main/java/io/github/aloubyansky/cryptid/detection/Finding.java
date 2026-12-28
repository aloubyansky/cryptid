package io.github.aloubyansky.cryptid.detection;

import java.util.Map;

/**
 * One use of cryptography in the code: a crypto object to report, with the objects linked to it,
 * directly or through others. Each is there once, however many link it. Values an object may have
 * are alternatives its events hold, and objects it may be linked to alternatives of its links.
 *
 * @param root the identity of the object to report
 * @param objects the objects by identity, in the order they were reached
 */
public record Finding(ObjectId root, Map<ObjectId, CryptoObject> objects) {
}
