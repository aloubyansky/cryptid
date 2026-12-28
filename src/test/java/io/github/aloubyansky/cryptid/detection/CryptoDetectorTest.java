package io.github.aloubyansky.cryptid.detection;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Set;

import org.junit.jupiter.api.Test;

import io.github.aloubyansky.cryptid.bytecode.AVal;

/** Checks how the causes of what isn't known are said. */
class CryptoDetectorTest {

    /**
     * A cause lost in another artifact is said where the occurrence's artifact calls or reads it,
     * then where it was lost: every place, in the artifacts that lost it, through any artifacts in
     * between, in the order causes have.
     */
    @Test
    void causesLostInAnotherArtifactSayWhereTheyAreReachedAndLost() {
        final AVal.Unknown lost = AVal.Unknown.of(AVal.Cause.CALL, "lib/It.drainTo", "lib/It.drainToString()Ljava/lang/String;",
                253);
        final AVal.Unknown nul = AVal.Unknown.of(AVal.Cause.COMPUTED, "null literal", "lib/It.of()Llib/It;", 9);
        final AVal.Unknown between = AVal.Unknown.of(AVal.Cause.CALL, "lib/It.drainToString", "mid/M.m()Ljava/lang/String;", 7,
                Set.of(lost));
        final AVal.Unknown field = AVal.Unknown.of(AVal.Cause.FIELD, "mid/M.f", "mid/M.m()Ljava/lang/String;", 8);
        final AVal.Unknown here = AVal.Unknown.of(AVal.Cause.CALL, "mid/M.m", "app/A.a()V", 176, Set.of(between, field, nul));
        assertEquals("call mid/M.m app/A.a()V:176 via call lib/It.drainTo lib/It.drainToString()Ljava/lang/String;:253"
                + "; field mid/M.f mid/M.m()Ljava/lang/String;:8; computed null literal lib/It.of()Llib/It;:9",
                CryptoDetector.render(here));
        assertEquals("call lib/It.drainTo lib/It.drainToString()Ljava/lang/String;:253", CryptoDetector.render(lost));
    }
}
