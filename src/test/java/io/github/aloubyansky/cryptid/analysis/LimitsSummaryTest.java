package io.github.aloubyansky.cryptid.analysis;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.AssetOccurrence;
import io.github.aloubyansky.cryptid.CodeLocation;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.Algorithm;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.Primitive;
import io.github.aloubyansky.cryptid.CryptoInventory;
import io.github.aloubyansky.cryptid.Limit;
import io.github.aloubyansky.cryptid.Limits;
import io.github.aloubyansky.cryptid.MethodId;
import io.github.aloubyansky.cryptid.OccurrenceMarks;
import io.github.aloubyansky.cryptid.bytecode.LimitMeter;

class LimitsSummaryTest {

    private final LimitMeter limits = new LimitMeter(Limits.defaults());

    private static CryptoInventory inventory(String... labels) {
        final CryptoInventory.Builder b = CryptoInventory.builder();
        final CodeLocation at = new CodeLocation(ArtifactCoordinates.jar("org.acme", "app", "1.0"), "org/acme/App.java",
                new MethodId("org.acme.App", "run", "()V"), 7, null);
        b.occurrence(b.asset("SHA-256", new Algorithm(Primitive.HASH, null, null, null, null, null, null)), at,
                AssetOccurrence.Role.USE,
                new OccurrenceMarks(false, List.of(), List.of(labels)));
        return b.build();
    }

    @Test
    void saysWhatALimitAffectsAndTheMostSeen() {
        limits.reached(Limit.INPUTS_PER_METHOD, 23, "app/A.a()V");
        limits.reached(Limit.INPUTS_PER_METHOD, 18, "app/A.b()V");
        final List<String> lines = LimitsSummary.of(inventory("inputs-per-method"), limits);
        assertEquals(1, lines.size());
        final String line = lines.get(0);
        assertTrue(line.startsWith("Limit inputs-per-method=16 ("), line);
        assertTrue(line.contains("was reached in 2 methods; 1 occurrences may be less precise for it, 0 of them reached;"
                + " the most seen is 23."), line);
    }

    @Test
    void leavesOutLimitsWithoutAnEffect() {
        limits.reached(Limit.CALLS_DOWN, 4, "app/A.a()V");
        assertEquals(List.of(), LimitsSummary.of(inventory(), limits));
    }

    @Test
    void saysWhereTheEffectIsNotKnown() {
        limits.reached(Limit.INTERPRETATIONS_PER_METHOD, 21, "app/A.a()V");
        assertTrue(LimitsSummary.of(inventory(), limits).get(0).contains("which occurrences it affects isn't known"));
    }

    @Test
    void saysWhatReusedResultsReached() {
        assertTrue(LimitsSummary.of(inventory("calls-down"), limits).get(0).contains("seen by an earlier run"));
    }
}
