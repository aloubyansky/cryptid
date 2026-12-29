package io.github.aloubyansky.cryptid.program;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReferenceArray;

/**
 * The names of a program's classes, methods and fields as numbers, each name kept once: methods as
 * {@code owner.name+descriptor}, fields as {@code owner.name}, classes by their internal names.
 *
 * <p>
 * Which number a name gets depends on the order JARs are read in by several threads, so it differs
 * between runs: numbers tell names apart and find them, and never order anything. Thread-safe.
 */
final class Names {

    private static final int CHUNK_BITS = 12;
    private static final int CHUNK = 1 << CHUNK_BITS;

    private final Map<String, Integer> ids = new ConcurrentHashMap<>();
    private final AtomicInteger next = new AtomicInteger();
    private final AtomicReferenceArray<String[]> chunks = new AtomicReferenceArray<>(1 << 15);

    /**
     * The number of a name, given on first use.
     *
     * @param name the name
     * @return its number
     */
    int id(String name) {
        final Integer known = ids.get(name);
        return known != null ? known : ids.computeIfAbsent(name, this::add);
    }

    /**
     * The number of a name, if it has one.
     *
     * @param name the name
     * @return its number, or -1
     */
    int find(String name) {
        final Integer known = ids.get(name);
        return known == null ? -1 : known;
    }

    /**
     * A name.
     *
     * @param id its number
     * @return the name, the same instance each time
     */
    String name(int id) {
        return chunks.get(id >> CHUNK_BITS)[id & (CHUNK - 1)];
    }

    /** Stores a name before its number is known to others, which get it from {@link #ids}. */
    private Integer add(String name) {
        final int id = next.getAndIncrement();
        final int c = id >> CHUNK_BITS;
        String[] chunk = chunks.get(c);
        if (chunk == null) {
            chunks.compareAndSet(c, null, new String[CHUNK]);
            chunk = chunks.get(c);
        }
        chunk[id & (CHUNK - 1)] = name;
        return id;
    }
}
