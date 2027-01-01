package io.github.aloubyansky.cryptid.analysis;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.List;
import java.util.Set;

import io.github.aloubyansky.cryptid.AnalysisInput;
import io.github.aloubyansky.cryptid.AnalysisOptions;
import io.github.aloubyansky.cryptid.CryptoInventory;
import io.github.aloubyansky.cryptid.EntryPoint;
import io.github.aloubyansky.cryptid.Limits;
import io.github.aloubyansky.cryptid.jca.Served;
import io.github.aloubyansky.cryptid.program.Program;
import io.github.aloubyansky.cryptid.reach.ProgramReach;
import io.github.aloubyansky.cryptid.scan.ArtifactScan;
import io.github.aloubyansky.cryptid.spec.Specs;
import io.github.aloubyansky.cryptid.util.Parallel;

/** Inventories of scans for tests, merged as an analysis does. */
public final class Inventories {

    private Inventories() {
    }

    /**
     * Merges scans without knowing what is reached, or which classes serve uses.
     *
     * @param scans the scans
     * @return the inventory
     */
    public static CryptoInventory of(ArtifactScan... scans) {
        return InventoryMerge.merge(List.of(scans), unknownReach(), Served.UNKNOWN, Limits.defaults());
    }

    /** What can run of a program without code, reachability turned off. */
    static ProgramReach unknownReach(EntryPoint... entryPoints) {
        final AnalysisInput.Builder input = AnalysisInput.builder();
        for (EntryPoint e : entryPoints) {
            input.entryPoint(e);
        }
        try (Program program = Program.read(List.of(), Set.of(), new Parallel(1))) {
            return ProgramReach.of(program, input.build(), AnalysisOptions.builder().reachability(false).build(),
                    Specs.load().entryPoints(), List.of());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
