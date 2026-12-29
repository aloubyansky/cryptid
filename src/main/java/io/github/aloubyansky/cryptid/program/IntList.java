package io.github.aloubyansky.cryptid.program;

import java.util.Arrays;

/** A growing list of numbers, optionally distinct, in the order added. */
final class IntList {

    /** Up to this many, distinct numbers are found by looking at each. */
    private static final int LINEAR = 16;
    private static final int[] NONE = {};

    private int[] values = NONE;
    private int size;
    /** Positions in {@link #values}, plus one, by the numbers' hashes; only for more than {@link #LINEAR} distinct ones. */
    private int[] table = NONE;

    int size() {
        return size;
    }

    int get(int i) {
        return values[i];
    }

    /** Adds a number. */
    void add(int value) {
        if (size == values.length) {
            values = Arrays.copyOf(values, Math.max(16, size * 2));
        }
        values[size++] = value;
    }

    /** Adds a number unless the list has it; all numbers of the list must be added so. */
    void addDistinct(int value) {
        if (size < LINEAR) {
            for (int i = 0; i < size; i++) {
                if (values[i] == value) {
                    return;
                }
            }
            add(value);
            return;
        }
        if (table.length < size * 2 + 2) {
            table = new int[Integer.highestOneBit(size) * 8];
            for (int i = 0; i < size; i++) {
                table[slot(values[i])] = i + 1;
            }
        }
        final int slot = slot(value);
        if (table[slot] == 0) {
            add(value);
            table[slot] = size;
        }
    }

    /** The slot holding a number, or the free one it would go into. */
    private int slot(int value) {
        final int mask = table.length - 1;
        int slot = (value * 0x9E3779B9 >>> 7) & mask;
        while (table[slot] != 0 && values[table[slot] - 1] != value) {
            slot = (slot + 1) & mask;
        }
        return slot;
    }

    /** Empties the list, keeping its room. */
    void clear() {
        size = 0;
        table = NONE;
    }

    /** Adds all numbers of another list. */
    void addAll(IntList other) {
        if (size + other.size > values.length) {
            values = Arrays.copyOf(values, Math.max(values.length * 2, size + other.size));
        }
        System.arraycopy(other.values, 0, values, size, other.size);
        size += other.size;
    }

    int[] toArray() {
        return size == 0 ? NONE : Arrays.copyOf(values, size);
    }
}
