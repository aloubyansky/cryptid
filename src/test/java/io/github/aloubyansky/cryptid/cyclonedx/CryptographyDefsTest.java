package io.github.aloubyansky.cryptid.cyclonedx;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Optional;
import org.junit.jupiter.api.Test;

class CryptographyDefsTest {

    private final CryptographyDefs defs = CryptographyDefs.get();

    @Test
    void ellipticCurvesByTheirNameInTheRegistry() {
        assertEquals(Optional.of("secg/secp256r1"), defs.ellipticCurve("secp256r1"));
        assertEquals(Optional.of("secg/secp384r1"), defs.ellipticCurve("SECP384R1"));
        assertEquals(Optional.of("nist/P-256"), defs.ellipticCurve("P-256"));
        assertEquals(Optional.of("other/Curve25519"), defs.ellipticCurve("Curve25519"));
    }

    @Test
    void namesTheRegistryHasNotHaveNone() {
        // the registry names the curve of Ed25519 Ed25519, not Edwards25519: no equivalences of ours
        assertEquals(Optional.empty(), defs.ellipticCurve("Edwards25519"));
        assertEquals(Optional.empty(), defs.ellipticCurve(null));
    }

    @Test
    void everyGroupOfTheRegistry() {
        // no name is in two groups today; one that is would get none rather than a guess
        assertEquals(Optional.of("brainpool/brainpoolP256r1"), defs.ellipticCurve("brainpoolP256r1"));
    }
}
