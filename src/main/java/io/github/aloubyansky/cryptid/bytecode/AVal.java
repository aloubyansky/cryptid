package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Abstract value of the bytecode interpreter: the constants a value may be, the enclosing method's
 * parameters it may be passed through from, and the objects it may refer to, identified by the call
 * site that created them ({@code new}, or a method returning an object). Values merge by union at
 * control flow joins.
 *
 * <p>Sets of constants and origins iterate in a fixed order (see {@link #ordered}), so that the
 * order values reach detection rules, and so the CBOM, is the same in every run. The JDK's {@code
 * Set.of} randomizes its iteration order per JVM.
 *
 * <p>The lattice is finite, so the data-flow analysis terminates: when a value may be more than
 * {@value #MAX_CONSTS} constants, it becomes {@code anyConst}, which absorbs all further constants.
 *
 * @param consts possible constant values: {@code String}, {@code Integer}, {@code Long}, ...; empty
 *     if {@code anyConst}
 * @param anyConst whether the value may be too many constants to track, i.e. no usable constant
 * @param params bit {@code p} set = the value may be the enclosing method's parameter {@code p},
 *     passed through unchanged (loads, stores, casts); values computed from a parameter don't
 *     carry it, since a caller's constant wouldn't be their value
 * @param stored parameters of other methods the value may be passed through from, by way of a
 *     field they were stored into, e.g. a constructor's parameter kept in a field; at most
 *     {@value #MAX_STORED}
 * @param origins ids of the call sites that may have created the object
 * @param wide whether the value takes two stack slots ({@code long}, {@code double})
 * @param self whether the value may be the receiver of the enclosing method, {@code this}
 */
public record AVal(Set<Object> consts, boolean anyConst, long params, Set<StoredParam> stored, Set<Integer> origins,
        boolean wide, boolean self) {

    /**
     * A value that isn't the enclosing method's receiver.
     *
     * @param consts possible constant values
     * @param anyConst whether the value may be too many constants to track
     * @param params the enclosing method's parameters it may be
     * @param stored parameters of other methods it may be passed through from, by way of a field
     * @param origins ids of the sites that may have created the object
     * @param wide whether the value takes two stack slots
     */
    public AVal(Set<Object> consts, boolean anyConst, long params, Set<StoredParam> stored, Set<Integer> origins,
            boolean wide) {
        this(consts, anyConst, params, stored, origins, wide, false);
    }

    /**
     * What a stored parameter was read on, in {@link StoredParam#objects}: objects of one analysis,
     * whose ids mean nothing in another. Ordered, and printed, by {@link #key()}, as the ints they
     * replace were.
     */
    public sealed interface Ref extends Comparable<Ref> {

        /**
         * The ordering key: an allocation site's id, -1 for the receiver, -2 and less for pending keys.
         *
         * @return the key
         */
        int key();

        @Override
        default int compareTo(Ref o) {
            return Integer.compare(key(), o.key());
        }
    }

    /**
     * The objects a {@code new} creates, possibly those an exact call returned only.
     *
     * @param site the id of the {@code new}
     * @param via the id of the call to the exact method returning them, e.g. a factory's, whose
     *     arguments are the method's parameters for them; -1 for any call
     */
    public record Alloc(int site, int via) implements Ref {

        /**
         * The objects a {@code new} creates, however they were returned.
         *
         * @param site the id of the {@code new}
         */
        public Alloc(int site) {
            this(site, -1);
        }

        @Override
        public int key() {
            return site;
        }

        @Override
        public int compareTo(Ref o) {
            final int c = Integer.compare(key(), o.key());
            return c != 0 || !(o instanceof Alloc a) ? c : Integer.compare(via, a.via);
        }

        @Override
        public String toString() {
            return via < 0 ? String.valueOf(site) : site + "@" + via;
        }
    }

    /** The receiver of the method reading the field, which a call to the method replaces with its own. */
    public record Receiver() implements Ref {
        @Override
        public int key() {
            return -1;
        }

        @Override
        public String toString() {
            return "-1";
        }
    }

    /**
     * The objects a map lookup returns for a key that is a method's parameters, resolved where the
     * method is called.
     *
     * @param id the pending key's id, -2 and less
     */
    public record PendingKey(int id) implements Ref {
        @Override
        public int key() {
            return id;
        }

        @Override
        public String toString() {
            return String.valueOf(id);
        }
    }

    /** In {@link StoredParam#objects}: the receiver of the method reading the field. */
    public static final Ref RECEIVER = new Receiver();

    /** The enclosing method's receiver, {@code this}. */
    static final AVal SELF = new AVal(Set.of(), false, 0, Set.of(), Set.of(), false, true);

    /**
     * A parameter of a method that stored it into a field, passed through unchanged.
     *
     * @param method the storing method, as in {@link CallSite#method()}
     * @param index the parameter index, not the local variable slot
     * @param objects the objects whose field it was read from, ascending; empty if any object's:
     *     then every caller of the storing method passes it
     */
    public record StoredParam(String method, int index, List<Ref> objects) {

        /**
         * A parameter stored into a field of any object.
         *
         * @param method the storing method
         * @param index the parameter index
         */
        public StoredParam(String method, int index) {
            this(method, index, List.of());
        }
    }

    /** Constants beyond this count are not tracked. */
    static final int MAX_CONSTS = 16;

    /** Stored parameters beyond this count are not tracked. */
    static final int MAX_STORED = 16;

    /** Parameters beyond this index aren't tracked. */
    static final int MAX_PARAMS = 63;

    /** Orders constants by type, then by value; consistent with {@code equals} for constant types. */
    @SuppressWarnings({"unchecked", "rawtypes"})
    private static final Comparator<Object> ORDER = Comparator.<Object, String>comparing(o -> o.getClass().getName())
            .thenComparing((a, b) -> a instanceof Comparable ca ? ca.compareTo(b) : a.toString().compareTo(b.toString()));

    static final AVal UNKNOWN = new AVal(Set.of(), false, 0, Set.of(), Set.of(), false);
    static final AVal UNKNOWN_WIDE = new AVal(Set.of(), false, 0, Set.of(), Set.of(), true);

    /**
     * A value nothing is known about.
     *
     * @param size the number of stack slots it takes
     * @return the unknown value of that size
     */
    static AVal unknown(int size) {
        return size == 2 ? UNKNOWN_WIDE : UNKNOWN;
    }

    /**
     * A constant.
     *
     * @param value the constant, e.g. a {@code String} or an {@code Integer}
     * @param size the number of stack slots it takes
     * @return the value
     */
    static AVal constant(Object value, int size) {
        return new AVal(Set.of(value), false, 0, Set.of(), Set.of(), size == 2);
    }

    /**
     * One of several constants.
     *
     * @param values the constants
     * @return the value, taking one stack slot
     */
    static AVal constants(Set<Object> values) {
        return new AVal(ordered(values), false, 0, Set.of(), Set.of(), false);
    }

    /**
     * A constant as text, where text is expected, e.g. a JCA name: a string, or a static field's
     * bare name, as constants of library fields were before they kept their owner.
     *
     * @param constant the constant, or {@code null}
     * @return the text, or {@code null} for a constant of another kind
     */
    public static String text(Object constant) {
        return constant instanceof String s ? s : constant instanceof StaticField f ? f.name() : null;
    }

    /**
     * An element of an array: one of the constants the array was built with. As for any value, the
     * constants are those known: an element given a value that isn't constant adds none.
     *
     * @param array the array's value
     * @param size the number of stack slots an element takes
     * @return the element's value
     */
    static AVal elementOf(AVal array, int size) {
        return new AVal(array.consts, false, 0, Set.of(), Set.of(), size == 2);
    }

    /**
     * The object a site creates.
     *
     * @param id the id of the creating site: a {@code new}, or a call returning an object
     * @return the value referring to it
     */
    static AVal origin(int id) {
        return new AVal(Set.of(), false, 0, Set.of(), Set.of(id), false);
    }

    /**
     * The value of a method parameter on entry.
     *
     * @param index the parameter index, not the local variable slot
     * @param size the number of slots the parameter takes
     * @return the value, passed through from the parameter; parameters beyond {@link #MAX_PARAMS}
     *     aren't tracked
     */
    static AVal param(int index, int size) {
        return new AVal(Set.of(), false, index < MAX_PARAMS ? 1L << index : 0, Set.of(), Set.of(), size == 2);
    }

    /**
     * A callee's value in a caller's terms: the callee's parameters it may be replaced with the
     * call's arguments, their constants, the caller's parameters and the fields they're stored from.
     *
     * @param args the call's arguments
     * @return the value, without objects: a callee's objects aren't the caller's
     */
    AVal inCaller(AVal[] args) {
        AVal result = new AVal(consts, anyConst, 0, stored, Set.of(), wide);
        for (int p = 0; p < AVal.MAX_PARAMS && p < args.length; p++) {
            if ((params & (1L << p)) != 0) {
                result = result.merge(new AVal(args[p].consts, args[p].anyConst, args[p].params, args[p].stored, Set.of(), wide));
            }
        }
        return result;
    }

    /**
     * This value, taking the given number of stack slots.
     *
     * @param size 1, or 2 for {@code long} and {@code double}
     * @return this value if its size is already that, otherwise a copy
     */
    AVal withSize(int size) {
        return (size == 2) == wide ? this : new AVal(consts, anyConst, params, stored, origins, size == 2, self);
    }

    /**
     * The constant, if the value is exactly one.
     *
     * @return the single constant value, or {@code null} if there are none or several
     */
    Object single() {
        return consts.size() == 1 ? consts.iterator().next() : null;
    }

    /**
     * Merges two values.
     *
     * @param o the other value
     * @return {@code this} if merging adds nothing, otherwise the union
     */
    AVal merge(AVal o) {
        if (o == this) {
            return this;
        }
        final boolean any = anyConst || o.anyConst;
        final boolean sameConsts = any ? anyConst : consts.containsAll(o.consts);
        final boolean sameOrigins = origins.containsAll(o.origins);
        final boolean sameParams = (params | o.params) == params;
        final boolean sameStored = stored.containsAll(o.stored) || stored.size() >= MAX_STORED;
        if (sameConsts && sameOrigins && sameParams && sameStored && (wide || !o.wide) && (self || !o.self)) {
            return this;
        }
        Set<Object> c;
        boolean anyResult = any;
        if (any) {
            c = Set.of();
        } else {
            final Set<Object> u = new HashSet<>(consts);
            u.addAll(o.consts);
            if (u.size() > MAX_CONSTS) {
                c = Set.of();
                anyResult = true;
            } else {
                c = ordered(u);
            }
        }
        final Set<Integer> r;
        if (sameOrigins) {
            r = origins;
        } else {
            final Set<Integer> u = new HashSet<>(origins);
            u.addAll(o.origins);
            r = ordered(u);
        }
        return new AVal(c, anyResult, params | o.params, union(stored, o.stored), r, wide || o.wide, self || o.self);
    }

    /**
     * Unites stored parameters, keeping at most {@value #MAX_STORED}, the first in {@link #ORDER},
     * so the result is the same whatever order values merge in.
     */
    static Set<StoredParam> union(Set<StoredParam> a, Set<StoredParam> b) {
        if (a.containsAll(b)) {
            return a;
        }
        final Set<StoredParam> u = new HashSet<>(a);
        u.addAll(b);
        final List<StoredParam> sorted = new ArrayList<>(ordered(u));
        return ordered(new HashSet<>(sorted.subList(0, Math.min(sorted.size(), MAX_STORED))));
    }

    /**
     * An unmodifiable copy of a set that iterates in ascending {@link #ORDER}, independent of the
     * order elements were added in and of the JVM.
     *
     * @param <E> the element type
     * @param set the elements
     * @return the ordered copy
     */
    static <E> Set<E> ordered(Set<E> set) {
        if (set.size() <= 1) {
            return Set.copyOf(set);
        }
        final List<E> sorted = new ArrayList<>(set);
        sorted.sort(ORDER);
        return Collections.unmodifiableSet(new LinkedHashSet<>(sorted));
    }
}
