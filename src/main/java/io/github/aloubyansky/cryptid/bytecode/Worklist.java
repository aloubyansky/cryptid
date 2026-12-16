package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import io.smallrye.classfile.ClassModel;
import io.smallrye.classfile.MethodModel;

/**
 * The methods an {@link Analyzer} interprets, numbered as units, with what each one's latest
 * interpretation read and the queue of those to interpret again: a unit is queued when something it
 * read changes, rather than found by scanning what each read. With {@link Workers}, each unit
 * carries the bits of the questions depending on it, and counts for them while it's queued or
 * being interpreted.
 */
final class Worklist {

    /** A unit's id by its method, {@code owner.name+descriptor}. */
    private final Map<String, Integer> ids = new HashMap<>();
    private final List<String> methods = new ArrayList<>();
    private final List<ClassModel> owners = new ArrayList<>();
    private final List<MethodModel> models = new ArrayList<>();
    /** What interpretations read, by {@link Analyzer}'s key -> the units whose latest interpretation read it. */
    private final Map<Long, Units> readers = new HashMap<>();

    /** The queue, a ring of unit ids, and whether each unit is in it. */
    private int[] queue = new int[64];
    private int head;
    private int size;
    private boolean[] queued = new boolean[64];
    /** Whether each unit is being interpreted, between {@link #poll} and {@link #finished}. */
    private boolean[] running = new boolean[64];
    /** Per unit, the bits of the questions depending on it, or {@code null}. */
    private long[][] bits = new long[64][];
    /** Counts units for questions, or {@code null} if no question waits on them. */
    private Workers workers;

    /** Interpretations of each unit since {@link #resetCounts}, and the units counted. */
    private int[] counts = new int[64];
    private int[] counted = new int[64];
    private int countedSize;

    /**
     * The unit of a method, numbered on first use.
     *
     * @return its id
     */
    int unit(String method, ClassModel owner, MethodModel model) {
        final Integer known = ids.get(method);
        if (known != null) {
            return known;
        }
        final int id = methods.size();
        ids.put(method, id);
        methods.add(method);
        owners.add(owner);
        models.add(model);
        if (id == queued.length) {
            queued = Arrays.copyOf(queued, id * 2);
            running = Arrays.copyOf(running, id * 2);
            bits = Arrays.copyOf(bits, id * 2);
            counts = Arrays.copyOf(counts, id * 2);
        }
        return id;
    }

    /** A method's unit, or -1 if it has none yet. */
    int id(String method) {
        final Integer id = ids.get(method);
        return id == null ? -1 : id;
    }

    String method(int unit) {
        return methods.get(unit);
    }

    ClassModel owner(int unit) {
        return owners.get(unit);
    }

    MethodModel model(int unit) {
        return models.get(unit);
    }

    boolean isEmpty() {
        return size == 0;
    }

    boolean queued(int unit) {
        return queued[unit];
    }

    /** Has units counted for the questions waiting on them. */
    void workers(Workers w) {
        this.workers = w;
    }

    /** Queues a unit last, unless queued already. */
    void addLast(int unit) {
        if (!queued[unit]) {
            grow();
            queue[(head + size++) % queue.length] = unit;
            queued[unit] = true;
            if (workers != null) {
                workers.count(bits[unit], 1);
            }
        }
    }

    /** Queues a unit first, to be interpreted next, moving it there if queued already. */
    void addFirst(int unit) {
        if (queued[unit]) {
            // its place further back is skipped when reached: see poll
            queued[unit] = false;
        } else if (workers != null) {
            workers.count(bits[unit], 1);
        }
        grow();
        head = (head - 1 + queue.length) % queue.length;
        queue[head] = unit;
        size++;
        queued[unit] = true;
    }

    /**
     * Takes the next unit off the queue.
     *
     * @return its id, or -1 if the queue is empty
     */
    int poll() {
        while (size > 0) {
            final int unit = queue[head];
            head = (head + 1) % queue.length;
            size--;
            // a unit moved first is in the ring twice: the first taken is the one that counts
            if (queued[unit]) {
                queued[unit] = false;
                running[unit] = true;
                return unit;
            }
        }
        return -1;
    }

    /** Ends the interpretation of a unit {@link #poll} gave, whether it ran or not. */
    void finished(int unit) {
        running[unit] = false;
        if (workers != null) {
            workers.count(bits[unit], -1);
        }
    }

    /** The bits of the questions depending on a unit, or {@code null}: not to be changed. */
    long[] bits(int unit) {
        return bits[unit];
    }

    /**
     * Adds questions depending on a unit, counting them while it's queued or being interpreted.
     *
     * @param unit the unit
     * @param add question bits
     * @return the bits it didn't have, or {@code null} if none
     */
    long[] spread(int unit, long[] add) {
        if (add == null) {
            return null;
        }
        final long[] b = bits[unit];
        long[] fresh = null;
        for (int i = 0; i < add.length; i++) {
            final long w = add[i] & ~(b == null || i >= b.length ? 0 : b[i]);
            if (w != 0) {
                if (fresh == null) {
                    fresh = new long[add.length];
                }
                fresh[i] = w;
            }
        }
        if (fresh == null) {
            return null;
        }
        final long[] merged = b == null ? new long[fresh.length] : Arrays.copyOf(b, Math.max(b.length, fresh.length));
        for (int i = 0; i < fresh.length; i++) {
            merged[i] |= fresh[i];
        }
        bits[unit] = merged;
        if (workers != null) {
            if (queued[unit]) {
                workers.count(fresh, 1);
            }
            if (running[unit]) {
                workers.count(fresh, 1);
            }
        }
        return fresh;
    }

    private void grow() {
        if (size == queue.length) {
            final int[] bigger = new int[queue.length * 2];
            for (int i = 0; i < size; i++) {
                bigger[i] = queue[(head + i) % queue.length];
            }
            queue = bigger;
            head = 0;
        }
    }

    /**
     * Records what a unit's latest interpretation read, replacing what the one before read.
     *
     * @param unit the unit
     * @param before the sorted keys the interpretation before read; empty if none
     * @param now the sorted keys this one read
     */
    void reads(int unit, long[] before, long[] now) {
        int i = 0;
        int j = 0;
        while (i < before.length && j < now.length) {
            final long b = before[i];
            final long n = now[j];
            if (b == n) {
                i++;
                j++;
            } else if (b < n) {
                final Units r = readers.get(b);
                if (r != null) {
                    r.remove(unit);
                }
                i++;
            } else {
                readers.computeIfAbsent(n, k -> new Units()).add(unit);
                j++;
            }
        }
        while (i < before.length) {
            final Units r = readers.get(before[i++]);
            if (r != null) {
                r.remove(unit);
            }
        }
        while (j < now.length) {
            readers.computeIfAbsent(now[j++], k -> new Units()).add(unit);
        }
    }

    /** Queues the units whose latest interpretation read a key. */
    void changed(long key) {
        final Units r = readers.get(key);
        if (r != null) {
            for (int i = 0; i < r.size; i++) {
                addLast(r.ids[i]);
            }
        }
    }

    /**
     * Counts an interpretation of a unit.
     *
     * @return the unit's interpretations since {@link #resetCounts}, this one included
     */
    int count(int unit) {
        if (counts[unit]++ == 0) {
            if (countedSize == counted.length) {
                counted = Arrays.copyOf(counted, countedSize * 2);
            }
            counted[countedSize++] = unit;
        }
        return counts[unit];
    }

    /** Starts counting interpretations anew, e.g. for an analysis. */
    void resetCounts() {
        for (int i = 0; i < countedSize; i++) {
            counts[counted[i]] = 0;
        }
        countedSize = 0;
    }

    /** Unit ids. */
    private static final class Units {
        private int[] ids = new int[4];
        private int size;

        /** Adds a unit, which {@link Worklist#reads} adds once: its reads before are removed first. */
        void add(int unit) {
            if (size == ids.length) {
                ids = Arrays.copyOf(ids, size * 2);
            }
            ids[size++] = unit;
        }

        void remove(int unit) {
            for (int i = 0; i < size; i++) {
                if (ids[i] == unit) {
                    ids[i] = ids[--size];
                    return;
                }
            }
        }
    }
}
