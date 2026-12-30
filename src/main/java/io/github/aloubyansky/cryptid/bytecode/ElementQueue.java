package io.github.aloubyansky.cryptid.bytecode;

import java.util.BitSet;

/**
 * A primitive FIFO worklist of element indices in {@code [0, capacity)}, deduplicating queued
 * entries via a {@link BitSet} to avoid boxing and redundant re-queueing.
 */
final class ElementQueue {
    private final int[] ring;
    private final BitSet queued;
    private int head;
    private int tail;
    private int size;

    ElementQueue(int capacity) {
        this.ring = new int[capacity];
        this.queued = new BitSet(capacity);
    }

    void reset() {
        head = 0;
        tail = 0;
        size = 0;
        queued.clear();
    }

    boolean isEmpty() {
        return size == 0;
    }

    void add(int index) {
        if (!queued.get(index)) {
            queued.set(index);
            ring[tail] = index;
            tail++;
            if (tail == ring.length) {
                tail = 0;
            }
            size++;
        }
    }

    int poll() {
        final int v = ring[head];
        head++;
        if (head == ring.length) {
            head = 0;
        }
        size--;
        queued.clear(v);
        return v;
    }
}
