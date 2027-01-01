package io.github.aloubyansky.cryptid.bytecode;

import java.util.AbstractSet;
import java.util.Arrays;
import java.util.Collection;
import java.util.Comparator;
import java.util.Iterator;
import java.util.NoSuchElementException;
import java.util.Set;

/**
 * An unmodifiable set backed by a sorted array: it iterates in ascending order, whatever order its
 * elements were added in and whatever the JVM, and two of them unite in one pass, allocating the
 * result only. The values of {@link AVal} are kept in these, so the order values reach detection,
 * and so the CBOM, is the same in every run. The JDK's {@code Set.of} randomizes its iteration
 * order per JVM.
 *
 * @param <E> the element type
 */
final class OrderedSet<E> extends AbstractSet<E> {

    private static final OrderedSet<Object> EMPTY = new OrderedSet<>(new Object[0], (a, b) -> 0);

    /** Ascending in {@link #order}, without two elements it orders as equal. */
    private final Object[] elements;
    private final Comparator<? super E> order;

    private OrderedSet(Object[] elements, Comparator<? super E> order) {
        this.elements = elements;
        this.order = order;
    }

    /**
     * The empty set.
     *
     * @param <E> the element type
     * @return the empty set, shared
     */
    @SuppressWarnings("unchecked")
    static <E> Set<E> empty() {
        return (Set<E>) EMPTY;
    }

    /**
     * A set of one element.
     *
     * @param <E> the element type
     * @param e the element
     * @param order the order further elements are kept in
     * @return the set
     */
    static <E> Set<E> of(E e, Comparator<? super E> order) {
        return new OrderedSet<>(new Object[] { e }, order);
    }

    /**
     * A set of elements, in an order: the set itself if it already is one.
     *
     * @param <E> the element type
     * @param c the elements
     * @param order their order, consistent with {@code equals}
     * @return the set
     */
    @SuppressWarnings("unchecked")
    static <E> Set<E> copyOf(Collection<? extends E> c, Comparator<? super E> order) {
        if (c instanceof OrderedSet<?> o && (o.elements.length == 0 || o.order == order)) {
            return (Set<E>) c;
        }
        if (c.isEmpty()) {
            return empty();
        }
        final Object[] a = c.toArray();
        Arrays.sort(a, (x, y) -> order.compare((E) x, (E) y));
        int n = 1;
        for (int i = 1; i < a.length; i++) {
            if (order.compare((E) a[i], (E) a[n - 1]) != 0) {
                a[n++] = a[i];
            }
        }
        return new OrderedSet<>(n == a.length ? a : Arrays.copyOf(a, n), order);
    }

    /**
     * The union of two sets of one order, keeping its first {@code max} elements.
     *
     * @param <E> the element type
     * @param a a set made by this class in {@code order}, or empty
     * @param b another
     * @param order their order
     * @param max the most elements kept
     * @return {@code a} if {@code b} adds nothing to it, {@code b} if {@code a} adds nothing to it,
     *         otherwise a new set
     */
    @SuppressWarnings("unchecked")
    static <E> Set<E> union(Set<E> a, Set<E> b, Comparator<? super E> order, int max) {
        if (b.isEmpty() || a == b) {
            return a;
        }
        if (a.isEmpty()) {
            return b;
        }
        final Object[] x = ((OrderedSet<E>) copyOf(a, order)).elements;
        final Object[] y = ((OrderedSet<E>) copyOf(b, order)).elements;
        final Object[] r = new Object[Math.min(x.length + y.length, Math.max(max, x.length))];
        int i = 0, j = 0, n = 0;
        while (n < r.length && (i < x.length || j < y.length)) {
            if (j == y.length) {
                r[n++] = x[i++];
            } else if (i == x.length) {
                r[n++] = y[j++];
            } else {
                final int c = x[i] == y[j] ? 0 : order.compare((E) x[i], (E) y[j]);
                r[n++] = c <= 0 ? x[i] : y[j];
                if (c <= 0) {
                    i++;
                }
                if (c >= 0) {
                    j++;
                }
            }
        }
        if (n == x.length && i == x.length) {
            return a;
        }
        if (n == y.length && j == y.length && i == x.length) {
            return b;
        }
        return new OrderedSet<>(n == r.length ? r : Arrays.copyOf(r, n), order);
    }

    /**
     * Whether a union with {@code b} would be larger than {@code max}.
     *
     * @param <E> the element type
     * @param a a set
     * @param b another
     * @param max the most elements kept
     * @return whether some element would be left out
     */
    static <E> boolean exceeds(Set<E> a, Set<E> b, int max) {
        if (a.size() + b.size() <= max) {
            return false;
        }
        int added = 0;
        for (E e : b) {
            if (!a.contains(e) && a.size() + ++added > max) {
                return true;
            }
        }
        return false;
    }

    @Override
    @SuppressWarnings("unchecked")
    public boolean contains(Object o) {
        if (elements.length == 0 || o == null) {
            return false;
        }
        try {
            int lo = 0, hi = elements.length - 1;
            while (lo <= hi) {
                final int mid = (lo + hi) >>> 1;
                final int c = order.compare((E) elements[mid], (E) o);
                if (c < 0) {
                    lo = mid + 1;
                } else if (c > 0) {
                    hi = mid - 1;
                } else {
                    return elements[mid].equals(o);
                }
            }
            return false;
        } catch (ClassCastException e) {
            return false;
        }
    }

    @Override
    @SuppressWarnings("unchecked")
    public boolean containsAll(Collection<?> c) {
        if (c instanceof OrderedSet<?> o && o.order == order) {
            if (o == this) {
                return true;
            }
            if (o.elements.length > elements.length) {
                return false;
            }
            // both ascending: one pass, comparing only what isn't the same instance, as most are
            int i = 0;
            for (Object e : o.elements) {
                while (i < elements.length && elements[i] != e && order.compare((E) elements[i], (E) e) < 0) {
                    i++;
                }
                if (i == elements.length || !elements[i].equals(e)) {
                    return false;
                }
            }
            return true;
        }
        return super.containsAll(c);
    }

    @Override
    public int size() {
        return elements.length;
    }

    @Override
    public Iterator<E> iterator() {
        return new Iterator<>() {
            private int i;

            @Override
            public boolean hasNext() {
                return i < elements.length;
            }

            @Override
            @SuppressWarnings("unchecked")
            public E next() {
                if (i >= elements.length) {
                    throw new NoSuchElementException();
                }
                return (E) elements[i++];
            }
        };
    }
}
