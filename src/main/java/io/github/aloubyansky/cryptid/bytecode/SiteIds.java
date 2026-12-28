package io.github.aloubyansky.cryptid.bytecode;

import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * The numbers of a program's allocation and call sites: an object created at a site is the same
 * wherever a value refers to it, whatever artifact creates it. Analyzers take numbers in ranges, so
 * that they don't wait for each other.
 */
final class SiteIds {

    private static final int RANGE_BITS = 10;
    private static final int RANGE = 1 << RANGE_BITS;

    /** Consecutive sites of an artifact: the method of each. */
    private record Range(String artifact, String[] methods) {
    }

    private final AtomicInteger next = new AtomicInteger();
    private final Map<Integer, Range> ranges = new ConcurrentHashMap<>();

    /**
     * The numbers of an artifact's sites, given by one thread at a time.
     *
     * @param artifact the artifact's path, or {@code null} for classes analyzed alone
     * @return the numbers
     */
    Numbering of(String artifact) {
        return new Numbering(artifact);
    }

    /**
     * The artifact a site is in.
     *
     * @param site the site's number
     * @return its path, or {@code null} if analyzed alone
     */
    String artifactOf(int site) {
        return ranges.get(site >> RANGE_BITS).artifact();
    }

    /**
     * The method a site is in.
     *
     * @param site the site's number
     * @return the method, {@code owner.name+descriptor}
     */
    String methodOf(int site) {
        return ranges.get(site >> RANGE_BITS).methods()[site & (RANGE - 1)];
    }

    /** Numbers an artifact's sites. */
    final class Numbering {
        private final String artifact;
        private Range range;
        private int id;

        private Numbering(String artifact) {
            this.artifact = artifact;
        }

        /** Whether a site is one of the artifact's. */
        boolean owns(int site) {
            final Range r = ranges.get(site >> RANGE_BITS);
            return r != null && Objects.equals(r.artifact(), artifact);
        }

        /** The method a site is in, whatever artifact's. */
        String methodOf(int site) {
            return SiteIds.this.methodOf(site);
        }

        /** The number of another site of a method. */
        int next(String method) {
            if ((id & (RANGE - 1)) == 0) {
                final int number = next.getAndIncrement();
                range = new Range(artifact, new String[RANGE]);
                ranges.put(number, range);
                id = number << RANGE_BITS;
            }
            range.methods()[id & (RANGE - 1)] = method;
            return id++;
        }
    }
}
