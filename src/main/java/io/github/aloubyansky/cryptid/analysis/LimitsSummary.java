package io.github.aloubyansky.cryptid.analysis;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

import io.github.aloubyansky.cryptid.AssetOccurrence;
import io.github.aloubyansky.cryptid.CryptoAsset;
import io.github.aloubyansky.cryptid.CryptoInventory;
import io.github.aloubyansky.cryptid.Limit;
import io.github.aloubyansky.cryptid.bytecode.LimitMeter;

/**
 * What a run says of its limits at its end: those that made occurrences less precise, or whose effect
 * isn't known, each with what's known to choose a higher value by.
 */
final class LimitsSummary {

    private LimitsSummary() {
    }

    /**
     * Describes the limits that matter. Whether a higher one changes an occurrence isn't known, only that it may.
     *
     * @param inventory the run's result, which names the limits by occurrence, also those of reused scans
     * @param limits the limits, with what this run saw of them
     * @return a line for each, in the limits' order; none for a limit reached without an effect on the result
     */
    static List<String> of(CryptoInventory inventory, LimitMeter limits) {
        final Map<Limit, int[]> affected = new EnumMap<>(Limit.class);
        for (CryptoAsset a : inventory.assets()) {
            for (AssetOccurrence o : a.occurrences()) {
                for (String label : o.limits()) {
                    final int[] counts = affected.computeIfAbsent(Limit.of(label).orElseThrow(), k -> new int[2]);
                    counts[0]++;
                    counts[1] += o.reachability() == AssetOccurrence.Reachability.REACHED ? 1 : 0;
                }
            }
        }
        final List<String> lines = new ArrayList<>();
        for (Limit l : Limit.values()) {
            final int[] counts = affected.get(l);
            // which occurrences depend on a method no longer interpreted isn't known
            final boolean anywhere = l == Limit.INTERPRETATIONS_PER_METHOD && limits.isReached(l);
            if (counts != null || anywhere) {
                lines.add(line(l, counts, limits));
            }
        }
        return lines;
    }

    private static String line(Limit l, int[] counts, LimitMeter limits) {
        final StringBuilder sb = new StringBuilder("Limit ").append(l.label()).append('=').append(limits.of(l))
                .append(" (").append(l.description()).append(") was reached");
        if (limits.methods(l) > 0) {
            sb.append(" in ").append(limits.methods(l)).append(" methods");
        }
        if (counts == null) {
            sb.append("; which occurrences it affects isn't known");
        } else {
            sb.append("; ").append(counts[0]).append(" occurrences may be less precise for it, ").append(counts[1])
                    .append(" of them reached");
        }
        if (!limits.isReached(l)) {
            sb.append("; seen by an earlier run, whose results are reused");
        } else if (l.stopsEarly()) {
            sb.append("; at least ").append(limits.most(l)).append(" needed");
        } else {
            sb.append("; the most seen is ").append(limits.most(l));
        }
        return sb.append(". A higher value may take longer: --limit ").append(l.label()).append("=<value>").toString();
    }
}
