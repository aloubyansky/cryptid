package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.UnaryOperator;

/**
 * Abstract value of the bytecode interpreter. It holds three kinds of fact, which follow different
 * rules where values leave a method:
 *
 * <ul>
 * <li>what the value is: the constants it may be, and whether those, with its sources, are all
 * it may be ({@link Completeness});
 * <li>where it comes from: the enclosing method's parameters it is passed through from
 * unchanged, and the parameters of other methods kept in fields ({@link StoredParam});
 * <li>which objects it refers to ({@link Ref}): the analysis's own, meaning nothing in another.
 * </ul>
 *
 * Only the first two leave the analysis: {@link #passed()} gives them, as a {@link Passed}, which
 * is what callers in other JARs and their answers are made of. Values merge by union at control
 * flow joins.
 *
 * <p>
 * A value that may be something nothing is known about says why: its {@link Unknown causes},
 * where the interpreter lost what it may be. A value with causes is open (roadmap: task 2b's
 * design).
 *
 * <p>
 * Sets iterate in a fixed order ({@link OrderedSet}), so that the order values reach detection
 * rules, and so the CBOM, is the same in every run.
 *
 * <p>
 * The lattice is finite, so the data-flow analysis terminates: when a value may be more than
 * {@value #MAX_CONSTS} constants, it is {@link Completeness#TOO_MANY}, which absorbs all further
 * constants. Every other limit marks the value {@link Completeness#OPEN}: nothing is dropped
 * without a mark.
 *
 * @param consts possible constant values: {@code String}, {@code Integer}, {@code Long}, a
 *        library's {@link StaticField}, ...; empty if {@link Completeness#TOO_MANY}
 * @param completeness whether the constants and sources are all the value may be
 * @param params bit {@code p} set = the value may be the enclosing method's parameter {@code p},
 *        passed through unchanged (loads, stores, casts); values computed from a parameter don't
 *        carry it, since a caller's constant wouldn't be their value
 * @param stored parameters of other methods the value may be passed through from, by way of a
 *        field they were stored into, e.g. a constructor's parameter kept in a field; at most
 *        {@value #MAX_STORED}
 * @param objects the objects it may refer to: created at a site ({@link Created}), or the
 *        enclosing method's receiver ({@link #RECEIVER})
 * @param selectors bit {@code p} set = the enclosing method's parameter {@code p} chooses the
 *        value, other than by being it: constants differing between the sides of a branch on it,
 *        what an exact method returns as selected by the argument passed for it, an element at an
 *        index computed from it; for a value without constants, e.g. a condition, the parameters it's
 *        computed from
 * @param causes why it may be something nothing is known about, at most {@value #MAX_CAUSES} and
 *        {@link #TOO_MANY_CAUSES} if more were left out
 * @param split what of it was read from which field of the enclosing method's receiver, {@code null}
 *        if that isn't known: the value is then any object's. The other components have all of it
 *        either way, so what doesn't know of the split takes too much, never too little
 */
public record AVal(Set<Object> consts, Completeness completeness, long params, Set<StoredParam> stored, Set<Ref> objects,
        long selectors, Set<Unknown> causes, Split split) {

    /**
     * A value by where it was read: a call on an object that's known puts in what that object's fields
     * hold (D26).
     *
     * @param rest what wasn't read from a field of the receiver
     * @param fields field, {@code owner.name} -> what was read from it on the receiver
     */
    public record Split(AVal rest, SortedMap<String, OfThis> fields) {
    }

    /**
     * What was read from a field of the receiver.
     *
     * @param value what's stored into the field in any object, stored parameters read on the receiver
     * @param unknown the value if nothing is stored into it, saying where it was read
     */
    public record OfThis(AVal value, AVal unknown) {
    }

    /** A value of which it isn't known what was read from a field of the receiver. */
    public AVal(Set<Object> consts, Completeness completeness, long params, Set<StoredParam> stored, Set<Ref> objects,
            long selectors, Set<Unknown> causes) {
        this(consts, completeness, params, stored, objects, selectors, causes, null);
    }

    /** The value with another split, or with {@code null} without. */
    AVal withSplit(Split other) {
        return other == split ? this : new AVal(consts, completeness, params, stored, objects, selectors, causes, other);
    }

    /** The value, all of it read from a field of the receiver. */
    AVal readFrom(String field, AVal unknown) {
        return withSplit(new Split(NONE, new TreeMap<>(Map.of(field, new OfThis(withSplit(null), unknown)))));
    }

    /** The value's split with each of its values changed, or {@code null} if it has none. */
    Split splitWith(UnaryOperator<AVal> change) {
        if (split == null) {
            return null;
        }
        final SortedMap<String, OfThis> fields = new TreeMap<>();
        split.fields.forEach((f, v) -> fields.put(f, new OfThis(change.apply(v.value), change.apply(v.unknown))));
        return new Split(change.apply(split.rest), fields);
    }

    /** The split of a union; {@code a}'s if {@code b} adds nothing to it. */
    private static Split merge(AVal a, AVal b) {
        if (a.split == null && b.split == null) {
            return null;
        }
        final AVal restOfA = a.split == null ? a : a.split.rest;
        final AVal rest = restOfA.merge(b.split == null ? b : b.split.rest);
        boolean same = a.split != null && rest == restOfA;
        final SortedMap<String, OfThis> fields = a.split == null ? new TreeMap<>() : new TreeMap<>(a.split.fields);
        if (b.split != null) {
            for (Map.Entry<String, OfThis> e : b.split.fields.entrySet()) {
                final OfThis v = fields.get(e.getKey());
                final OfThis o = e.getValue();
                final OfThis merged = v == null ? o : new OfThis(v.value.merge(o.value), v.unknown.merge(o.unknown));
                if (v == null || merged.value != v.value || merged.unknown != v.unknown) {
                    fields.put(e.getKey(), merged);
                    same = false;
                }
            }
        }
        return same ? a.split : new Split(rest, fields);
    }

    /**
     * Normalizes the sets to {@link OrderedSet}s, so every value iterates in the same order; a
     * value with causes is open.
     */
    public AVal {
        consts = OrderedSet.copyOf(consts, ORDER);
        stored = OrderedSet.copyOf(stored, STORED_ORDER);
        objects = OrderedSet.copyOf(objects, REF_ORDER);
        causes = OrderedSet.copyOf(causes, CAUSE_ORDER);
        if (!causes.isEmpty() && completeness == Completeness.EXACT) {
            completeness = Completeness.OPEN;
        } else if (causes.isEmpty() && completeness != Completeness.EXACT) {
            // open is having a cause: every way the interpreter loses a value says why
            throw new IllegalArgumentException("A value " + completeness + " without a cause");
        }
    }

    /** A value without causes. */
    public AVal(Set<Object> consts, Completeness completeness, long params, Set<StoredParam> stored, Set<Ref> objects,
            long selectors) {
        this(consts, completeness, params, stored, objects, selectors, Set.of());
    }

    /**
     * Why a value may be something nothing is known about: where the interpreter lost what it may
     * be. {@link Cause#CALL}, {@link Cause#LOOKUP}, {@link Cause#FIELD} and {@link
     * Cause#NO_CALLERS} say the value is chosen outside the analyzed code, the others that the
     * analysis didn't follow it.
     *
     * @param kind how it was lost
     * @param detail what it was lost to, e.g. the method called or the field read
     * @param method the method where it was lost, {@code owner.name+descriptor}; {@code null} where
     *        the value is reported, e.g. for a limit reached merging
     * @param line the source line of the instruction there, 0 if the method has no line table,
     *        -1 if none
     * @param via where it was lost inside another artifact's method or field this one reads, every
     *        place, in their order, for a cause reported at that call or read: one cause per call,
     *        so the cap on causes counts the places in this artifact's code; {@code null} if it was
     *        lost here
     */
    public record Unknown(Cause kind, String detail, String method, int line, Set<Unknown> via)
            implements
                Comparable<Unknown> {

        private static final Map<Unknown, Unknown> INTERNED = new ConcurrentHashMap<>();

        /** The detail of {@code null}, of kind {@link Cause#COMPUTED}. */
        static final String NULL = "null literal";

        /** Whether it's {@code null} rather than something lost: no object, and no name. */
        boolean isNull() {
            return kind == Cause.COMPUTED && NULL.equals(detail);
        }

        /**
         * A cause, the same instance for equal causes, so that values hold one copy of each.
         *
         * @param kind how it was lost
         * @param detail what it was lost to
         * @param method where, or {@code null}
         * @param line the instruction's source line there, -1 if none
         * @return the cause
         */
        public static Unknown of(Cause kind, String detail, String method, int line) {
            return of(kind, detail, method, line, null);
        }

        /**
         * A cause reported at a call or read of another artifact's, the same instance for equal
         * causes.
         *
         * @param kind how it was lost
         * @param detail what it was lost to: the method called or the field read
         * @param method where, the calling or reading method
         * @param line the instruction's source line there, -1 if none
         * @param via where it was lost in the other artifact, {@code null} or empty if here
         * @return the cause
         */
        public static Unknown of(Cause kind, String detail, String method, int line, Collection<Unknown> via) {
            final Unknown u = new Unknown(kind, detail, method, line,
                    via == null || via.isEmpty() ? null : OrderedSet.copyOf(via, Comparator.naturalOrder()));
            final Unknown known = INTERNED.putIfAbsent(u, u);
            return known == null ? u : known;
        }

        /**
         * By kind, detail, method (none first), line, then what it was lost through (none first),
         * place by place, a set ahead of a longer one it starts.
         * Written out rather than as a chain of {@link Comparator}s: values merge causes all the
         * time, and each link of a chain is a call of its own (measured 2026-12-17: adding
         * {@link #via} as a link cost WildFly about a second). Causes are interned, so the same
         * instance is equal at once.
         */
        @Override
        public int compareTo(Unknown o) {
            if (this == o) {
                return 0;
            }
            int c = kind.compareTo(o.kind);
            if (c != 0) {
                return c;
            }
            c = detail.compareTo(o.detail);
            if (c != 0) {
                return c;
            }
            if (method != o.method) {
                if (method == null) {
                    return -1;
                }
                if (o.method == null) {
                    return 1;
                }
                c = method.compareTo(o.method);
                if (c != 0) {
                    return c;
                }
            }
            c = Integer.compare(line, o.line);
            if (c != 0 || via == o.via) {
                return c;
            }
            if (via == null || o.via == null) {
                return via == null ? -1 : 1;
            }
            final Iterator<Unknown> a = via.iterator();
            final Iterator<Unknown> b = o.via.iterator();
            while (a.hasNext() && b.hasNext()) {
                c = a.next().compareTo(b.next());
                if (c != 0) {
                    return c;
                }
            }
            return Integer.compare(via.size(), o.via.size());
        }
    }

    /** How a value was lost (roadmap: task 2b's design, point 1). */
    public enum Cause {
        /** A call into code the analysis doesn't follow; the detail is the method called. */
        CALL,
        /** A map lookup by a key that isn't constant; the detail is the method called. */
        LOOKUP,
        /** A field without a known value, or read on an object of unknown origin; the detail is the field. */
        FIELD,
        /** A parameter of a method nothing analyzed calls; the detail is the method. */
        NO_CALLERS,
        /** An operation the interpreter doesn't fold on constants or parameters; the detail is the operation. */
        COMPUTED,
        /** An element of an array other code may write. */
        ARRAY,
        /**
         * An object the value is, which the analysis doesn't model as a constant: one created there,
         * {@code this}, a caught exception; the detail says which, e.g. {@code new java/lang/String}.
         */
        OBJECT,
        /** A limit of the analysis; the detail is which. */
        LIMIT;

        /**
         * The kind as the CBOM writes it.
         *
         * @return e.g. {@code no-callers}
         */
        public String label() {
            return name().toLowerCase(Locale.ROOT).replace('_', '-');
        }
    }

    /** A value no parameter selects. */
    public AVal(Set<Object> consts, Completeness completeness, long params, Set<StoredParam> stored, Set<Ref> objects) {
        this(consts, completeness, params, stored, objects, 0);
    }

    /**
     * Whether a value's constants and sources are all it may be.
     */
    public enum Completeness {
        /** They are: the value is one of the constants, or of the values of its sources. */
        EXACT,
        /**
         * It may also be something else: a value computed at runtime, {@code null}, an object, or
         * what a limit left out. The constants are those known.
         */
        OPEN,
        /** It may be more constants than are tracked: none is kept. */
        TOO_MANY;

        /**
         * The completeness of a union.
         *
         * @param o another
         * @return the less complete of the two
         */
        Completeness max(Completeness o) {
            return compareTo(o) >= 0 ? this : o;
        }
    }

    /**
     * An object a value may refer to, or a stored parameter was read on ({@link
     * StoredParam#objects}). An object created at a site is the same in the whole program ({@link
     * SiteIds}); a pending key means nothing in another analysis, see {@link Row}. Ordered, and
     * printed, by {@link #key()}.
     */
    public sealed interface Ref extends Comparable<Ref> permits Created, Receiver, ThisOf, PendingKey, Row, AnyObject {

        /**
         * The ordering key: a site's id, -1 for the receiver, -2 and less for pending keys, {@link
         * Integer#MIN_VALUE} for any object, and the next ones for a row and another method's receiver.
         *
         * @return the key
         */
        int key();

        @Override
        default int compareTo(Ref o) {
            final int c = Integer.compare(key(), o.key());
            return c != 0 ? c : getClass().getName().compareTo(o.getClass().getName());
        }
    }

    /** An object created at a site of the analysis: a {@code new}, or a call returning it. */
    public sealed interface Created extends Ref permits Alloc, Result {

        /**
         * The creating site.
         *
         * @return its id, as {@link CallSite#created()} gives it
         */
        int site();

        @Override
        default int key() {
            return site();
        }
    }

    /**
     * The objects a {@code new} creates, possibly those an exact call returned only.
     *
     * @param site the id of the {@code new}
     * @param via the id of the call to the exact method returning them, e.g. a factory's, whose
     *        arguments are the method's parameters for them; -1 for any call
     * @param row whether it's one of all a map holds, looked up by a key that isn't known: it may be
     *        any of them, and nothing in the code says which
     */
    public record Alloc(int site, int via, boolean row) implements Created {

        /**
         * The objects a {@code new} creates that a call returned.
         *
         * @param site the id of the {@code new}
         * @param via the id of the call, -1 for any
         */
        public Alloc(int site, int via) {
            this(site, via, false);
        }

        /**
         * The objects a {@code new} creates, however they were returned.
         *
         * @param site the id of the {@code new}
         */
        public Alloc(int site) {
            this(site, -1);
        }

        @Override
        public int compareTo(Ref o) {
            final int c = Created.super.compareTo(o);
            if (c != 0 || !(o instanceof Alloc a)) {
                return c;
            }
            final int v = Integer.compare(via, a.via);
            return v != 0 ? v : Boolean.compare(row, a.row);
        }

        /** The same objects, as one of all a map holds. */
        Alloc asRow() {
            return row ? this : new Alloc(site, via, true);
        }

        @Override
        public String toString() {
            return (via < 0 ? String.valueOf(site) : site + "@" + via) + (row ? "?" : "");
        }
    }

    /**
     * The object a call returns, whatever method it runs: which objects those are, {@link HeapView}
     * finds where it can.
     *
     * @param site the id of the call
     */
    public record Result(int site) implements Created {
        @Override
        public String toString() {
            return "r" + site;
        }
    }

    /** The receiver of the enclosing method, {@code this}, which a call to the method replaces with its own. */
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
     * The receiver of a method, in a value that left the method: of the objects the method runs on,
     * not of any.
     *
     * @param method the method, {@code owner.name+descriptor}
     */
    public record ThisOf(String method) implements Ref {
        @Override
        public int key() {
            return Integer.MIN_VALUE + 2;
        }

        @Override
        public int compareTo(Ref o) {
            return o instanceof ThisOf t ? method.compareTo(t.method) : Ref.super.compareTo(o);
        }

        /** The class declaring the method: what the objects are of, or of a subclass. */
        String type() {
            return method.substring(0, method.indexOf('.'));
        }

        @Override
        public String toString() {
            return "this of " + method;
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

    /**
     * What a map holds, for a lookup in it from another artifact.
     *
     * @param rows key -> the objects stored under it, ascending
     * @param anyKey the objects stored under keys that aren't known, ascending
     */
    public record Table(Map<Object, List<Ref>> rows, List<Ref> anyKey) {
    }

    /**
     * A {@link PendingKey} that left its analysis with what a method returns: the objects a map
     * lookup returns for a key that is the method's parameters, chosen where the method is called.
     *
     * @param params the method's parameters the key is, one bit each
     * @param table what the map holds
     */
    public record Row(long params, Table table) implements Ref {
        @Override
        public int key() {
            return Integer.MIN_VALUE + 1;
        }

        @Override
        public int compareTo(Ref o) {
            final int c = Ref.super.compareTo(o);
            if (c != 0 || !(o instanceof Row r)) {
                return c;
            }
            final int p = Long.compare(params, r.params);
            return p != 0 || table.equals(r.table) ? p : table.toString().compareTo(r.table.toString());
        }

        @Override
        public String toString() {
            return "row by " + params + " of " + table.rows().size();
        }
    }

    /** In {@link StoredParam#objects}, alone: any object's field, so every caller of the storing method passes it. */
    public record AnyObject() implements Ref {
        @Override
        public int key() {
            return Integer.MIN_VALUE;
        }

        @Override
        public String toString() {
            return "*";
        }
    }

    /** The enclosing method's receiver, {@code this}. */
    public static final Ref RECEIVER = new Receiver();

    /** Any object, see {@link AnyObject}. */
    public static final Ref ANY_OBJECT = new AnyObject();

    /**
     * A parameter of a method that stored it into a field, passed through unchanged.
     *
     * @param method the storing method, as in {@link CallSite#method()}
     * @param index the parameter index, not the local variable slot
     * @param objects the objects whose field it was read from, ascending; {@link #ANY_OBJECT} alone
     *        if any object's: then every caller of the storing method passes it
     */
    public record StoredParam(String method, int index, List<Ref> objects) implements Comparable<StoredParam> {

        /** Checks that the objects are some, and {@link #ANY_OBJECT} only alone. */
        public StoredParam {
            if (objects.isEmpty() || objects.size() > 1 && objects.contains(ANY_OBJECT)) {
                throw new IllegalArgumentException("objects: " + objects);
            }
        }

        /**
         * A parameter stored into a field of any object.
         *
         * @param method the storing method
         * @param index the parameter index
         */
        public StoredParam(String method, int index) {
            this(method, index, List.of(ANY_OBJECT));
        }

        /**
         * Whether it was read on any object.
         *
         * @return {@code true} if every caller of the storing method passes it
         */
        public boolean anyObject() {
            return objects.get(0) == ANY_OBJECT;
        }

        /**
         * The same parameter read on any object, as the callers of the storing method see it.
         *
         * @return this, if already any object's
         */
        StoredParam ofAnyObject() {
            return anyObject() ? this : new StoredParam(method, index);
        }

        /**
         * The same parameter where it leaves a method, e.g. passed to another or stored into another
         * object's field: read on the method's receiver, it says whose receiver that is.
         *
         * @param from the method, {@code owner.name+descriptor}
         * @return this, if it wasn't read on the receiver
         */
        StoredParam outOf(String from) {
            if (!objects.contains(RECEIVER)) {
                return this;
            }
            final Set<Ref> refs = new HashSet<>(objects);
            refs.remove(RECEIVER);
            refs.add(new ThisOf(from));
            return new StoredParam(method, index, sorted(refs));
        }

        /** The class the objects it was read on are of, or of a subclass; {@code null} if any. */
        String readOn() {
            return objects.size() == 1 && objects.get(0) instanceof ThisOf t ? t.type() : null;
        }

        @Override
        public int compareTo(StoredParam o) {
            int c = method.compareTo(o.method);
            if (c == 0) {
                c = Integer.compare(index, o.index);
            }
            for (int i = 0; c == 0 && i < Math.min(objects.size(), o.objects.size()); i++) {
                c = objects.get(i).compareTo(o.objects.get(i));
            }
            return c != 0 ? c : Integer.compare(objects.size(), o.objects.size());
        }
    }

    /**
     * What of a value may leave its analysis: its constants and sources, the objects created
     * at sites it may be, and stored parameters with the objects they were read on, a {@link PendingKey} as
     * a {@link Row}. Callers in other JARs,
     * return summaries and the answers to their questions are made of these.
     *
     * @param consts the constants it may be
     * @param completeness whether those and the sources are all it may be
     * @param params the method's parameters it may be passed through from
     * @param stored parameters of other methods it may be passed through from, by way of a field,
     * @param selectors the method's parameters choosing it, see {@link AVal#selectors()}
     * @param causes why it may be something nothing is known about, see {@link AVal#causes()}
     * @param objects the objects created at sites it may be, a lookup's as {@link Row}; {@link
     *        #ANY_OBJECT} alone if it may be others
     * @param split what a method returns of its receiver's fields, see {@link AVal#split()}
     */
    public record Passed(Set<Object> consts, Completeness completeness, long params, Set<StoredParam> stored, long selectors,
            Set<Unknown> causes, Set<Ref> objects, Split split) {

        /** A value of which it isn't known what was read from a field of the receiver. */
        public Passed(Set<Object> consts, Completeness completeness, long params, Set<StoredParam> stored, long selectors,
                Set<Unknown> causes, Set<Ref> objects) {
            this(consts, completeness, params, stored, selectors, causes, objects, null);
        }

        /** A value without objects. */
        public Passed(Set<Object> consts, Completeness completeness, long params, Set<StoredParam> stored, long selectors,
                Set<Unknown> causes) {
            this(consts, completeness, params, stored, selectors, causes, Set.of());
        }

        /** Checks that nothing is left that means something in one analysis only. */
        public Passed {
            consts = OrderedSet.copyOf(consts, ORDER);
            stored = OrderedSet.copyOf(stored, STORED_ORDER);
            causes = OrderedSet.copyOf(causes, CAUSE_ORDER);
            objects = OrderedSet.copyOf(objects, REF_ORDER);
            for (StoredParam sp : stored) {
                for (Ref o : sp.objects()) {
                    if (o instanceof PendingKey) {
                        throw new IllegalArgumentException("a key of an analysis: " + sp);
                    }
                }
            }
        }

        /**
         * Whether it carries anything a caller could resolve.
         *
         * @return {@code true} if it has constants, parameters or stored parameters
         */
        public boolean isEmpty() {
            return consts.isEmpty() && params == 0 && stored.isEmpty();
        }
    }

    /**
     * Constants beyond this count are not tracked. Above the 17 URIs xmlsec's {@code SignatureBaseRSA}
     * looks its algorithm up by, one for each subclass: beyond it a lookup finds nothing.
     */
    static final int MAX_CONSTS = 32;

    /** Stored parameters beyond this count are not tracked. */
    static final int MAX_STORED = 16;

    /** Parameters beyond this index aren't tracked. */
    static final int MAX_PARAMS = 63;

    /** Causes beyond this count are not tracked: {@link #TOO_MANY_CAUSES}, kept besides, stands for them. */
    static final int MAX_CAUSES = 8;

    /** What a value with more causes than tracked keeps for the rest. */
    static final Unknown TOO_MANY_CAUSES = Unknown.of(Cause.LIMIT, "causes", null, -1);

    /** What a value with more constants than tracked keeps for them. */
    static final Unknown TOO_MANY_CONSTANTS = Unknown.of(Cause.LIMIT, "too-many", null, -1);

    /** What a value with more stored parameters than tracked keeps for the rest. */
    static final Unknown TOO_MANY_STORED = Unknown.of(Cause.LIMIT, "stored", null, -1);

    /** Orders constants by type, then by value; consistent with {@code equals} for constant types. */
    @SuppressWarnings({ "unchecked", "rawtypes" })
    static final Comparator<Object> ORDER = (a, b) -> {
        if (a.getClass() != b.getClass()) {
            return a.getClass().getName().compareTo(b.getClass().getName());
        }
        return a instanceof Comparable ca ? ca.compareTo(b) : a.toString().compareTo(b.toString());
    };

    private static final Comparator<StoredParam> STORED_ORDER = Comparator.naturalOrder();
    static final Comparator<Ref> REF_ORDER = Comparator.naturalOrder();
    private static final Comparator<Unknown> CAUSE_ORDER = Comparator.naturalOrder();

    /**
     * No value yet: what a merge over the paths reaching a point starts from, e.g. a call's
     * arguments or a method's returned value, which every path adds to.
     */
    static final AVal NONE = new AVal(Set.of(), Completeness.EXACT, 0, Set.of(), Set.of());

    /**
     * No value yet, told apart from {@link #NONE} by identity: what a summary not made yet gives,
     * e.g. a method or a field's writers not interpreted yet. What's computed from it, or returned
     * by a call given it, is no value yet either, until the reader is interpreted again once the
     * summary is made; a summary made that is no value, e.g. of a method that always throws, is
     * {@link #NONE} and is read as such.
     */
    static final AVal PENDING = new AVal(Set.of(), Completeness.EXACT, 0, Set.of(), Set.of());

    /**
     * A value nothing is known about where the interpreter models none: a local not yet stored, a
     * placeholder a call's arguments start from. Where a value is lost, {@link #unknown(Unknown)}
     * says why.
     */
    static final AVal UNKNOWN = new AVal(Set.of(), Completeness.OPEN, 0, Set.of(), Set.of(), 0,
            OrderedSet.of(Unknown.of(Cause.LIMIT, "unmodeled", null, -1), CAUSE_ORDER));

    /**
     * A value nothing is known about, for a cause.
     *
     * @param cause why
     * @return the value
     */
    static AVal unknown(Unknown cause) {
        return new AVal(Set.of(), Completeness.OPEN, 0, Set.of(), Set.of(), 0, OrderedSet.of(cause, CAUSE_ORDER));
    }

    /**
     * A value nothing is known about, derived from others by an operation: their causes, but an
     * operand being an object, e.g. the array an element is read from or the builder a string is
     * built in, isn't why; the operation is, unless an operand is lost otherwise.
     *
     * @param operands the values it's derived from
     * @param operation the operation's own cause
     * @return the value, not selected by parameters
     */
    static AVal unknown(List<AVal> operands, Unknown operation) {
        return new AVal(Set.of(), Completeness.OPEN, 0, Set.of(), Set.of(), 0, derivedCauses(operands, operation));
    }

    private static Set<Unknown> derivedCauses(List<AVal> operands, Unknown operation) {
        Set<Unknown> c = Set.of();
        for (AVal o : operands) {
            for (Unknown u : o.causes) {
                if (u.kind() != Cause.OBJECT) {
                    c = causes(c, OrderedSet.of(u, CAUSE_ORDER));
                }
            }
        }
        return c.isEmpty() ? OrderedSet.of(operation, CAUSE_ORDER) : c;
    }

    /** The enclosing method's receiver, {@code this}. */
    static final AVal SELF = new AVal(Set.of(), Completeness.OPEN, 0, Set.of(), Set.of(RECEIVER), 0,
            OrderedSet.of(Unknown.of(Cause.OBJECT, "this", null, -1), CAUSE_ORDER));

    /**
     * A constant.
     *
     * @param value the constant, e.g. a {@code String} or an {@code Integer}
     * @return the value
     */
    static AVal constant(Object value) {
        return new AVal(OrderedSet.of(value, ORDER), Completeness.EXACT, 0, Set.of(), Set.of());
    }

    /**
     * One of several constants.
     *
     * @param values the constants
     * @return the value
     */
    static AVal constants(Set<Object> values) {
        return new AVal(values, Completeness.EXACT, 0, Set.of(), Set.of());
    }

    /**
     * Its constants, where it's nothing else.
     *
     * @return the constants, or {@code null} if it may be something else, or none is known
     */
    public Set<Object> exactConsts() {
        return completeness == Completeness.EXACT && params == 0 && stored.isEmpty() && !consts.isEmpty() ? consts : null;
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
     * The object a {@code new} creates.
     *
     * @param site the id of the {@code new}
     * @param cause the allocation, an {@link Cause#OBJECT}; {@code null} for a constant, an enum's
     *        own, which is all it is
     * @return the value referring to it
     */
    static AVal allocated(int site, Unknown cause) {
        if (cause == null) {
            return new AVal(Set.of(), Completeness.EXACT, 0, Set.of(), OrderedSet.of(new Alloc(site), REF_ORDER));
        }
        return new AVal(Set.of(), Completeness.OPEN, 0, Set.of(), OrderedSet.of(new Alloc(site), REF_ORDER), 0,
                OrderedSet.of(cause, CAUSE_ORDER));
    }

    /**
     * The object a call returns.
     *
     * @param site the id of the call
     * @param causes why what it returns isn't known
     * @return the value referring to it, which may be anything else
     */
    static AVal result(int site, Set<Unknown> causes) {
        return new AVal(Set.of(), Completeness.OPEN, 0, Set.of(), OrderedSet.of(new Result(site), REF_ORDER), 0, causes);
    }

    /**
     * The value of a method parameter on entry.
     *
     * @param index the parameter index, not the local variable slot
     * @return the value, passed through from the parameter; a parameter beyond {@link #MAX_PARAMS}
     *         isn't tracked, so its value is open
     */
    static AVal param(int index) {
        return index < MAX_PARAMS ? new AVal(Set.of(), Completeness.EXACT, 1L << index, Set.of(), Set.of())
                : unknown(Unknown.of(Cause.LIMIT, "parameters", null, -1));
    }

    /**
     * A callee's value in a caller's terms: the callee's parameters it may be replaced with the
     * call's arguments, their constants, the caller's parameters and the fields they're stored from.
     *
     * @param args the call's arguments
     * @return the value, without objects: a callee's objects aren't the caller's
     */
    AVal inCaller(AVal[] args) {
        // a parameter selecting the value: what the caller's argument depends on selects it
        long s = 0;
        for (int p = 0; p < AVal.MAX_PARAMS && p < args.length && selectors >>> p != 0; p++) {
            if ((selectors & (1L << p)) != 0) {
                s |= args[p].dependsOn();
            }
        }
        AVal result = new AVal(consts, completeness, 0, stored, Set.of(), s, causes);
        for (int p = 0; p < AVal.MAX_PARAMS && p < args.length && params >>> p != 0; p++) {
            if ((params & (1L << p)) != 0) {
                result = result.merge(new AVal(args[p].consts, args[p].completeness, args[p].params, args[p].stored, Set.of(),
                        args[p].selectors, args[p].causes));
            }
        }
        // what's read from fields has no parameters
        return split == null ? result : result.withSplit(new Split(split.rest.inCaller(args), split.fields));
    }

    /**
     * The parameters the value depends on: those it may be, and those selecting it.
     *
     * @return the mask
     */
    public long dependsOn() {
        return params | selectors;
    }

    /**
     * The value, also selected by parameters.
     *
     * @param mask the parameters
     * @return {@code this} if they select it already
     */
    AVal selectedBy(long mask) {
        return (mask & ~selectors) == 0 ? this
                : new AVal(consts, completeness, params, stored, objects, selectors | mask, causes);
    }

    /**
     * A value computed from others by an operation the interpreter doesn't fold: selected by the
     * parameters they depend on, with their causes or, if they have none, the operation's own, a
     * gap of the analysis's (roadmap: task 2b's design, point 2).
     *
     * @param operands the values it's computed from
     * @param operation the operation's cause, if the operands have none
     * @return the value
     */
    static AVal computed(List<AVal> operands, Unknown operation) {
        long mask = 0;
        for (AVal o : operands) {
            if (o == PENDING) {
                return PENDING;
            }
            mask |= o.dependsOn();
        }
        return new AVal(Set.of(), Completeness.OPEN, 0, Set.of(), Set.of(), mask, derivedCauses(operands, operation));
    }

    /**
     * A value that left another analysis, e.g. what a method of another artifact returns: stored
     * parameters read on that method's receiver are left for the call to resolve ({@link
     * HeapView#onCall}).
     *
     * @param passed the value
     * @return it, with the objects created at sites a static field holds, if those are all
     */
    static AVal of(Passed passed) {
        final List<Ref> created = new ArrayList<>(passed.objects().size());
        for (Ref o : passed.objects()) {
            if (!(o instanceof Created)) {
                created.clear();
                break;
            }
            created.add(o);
        }
        return new AVal(passed.consts(), passed.completeness(), passed.params(), passed.stored(),
                OrderedSet.copyOf(created, REF_ORDER), passed.selectors(), passed.causes(), passed.split());
    }

    /**
     * The value without the objects its stored parameters were read on, where those aren't
     * followed: any object's, as the callers of the storing method see them. What a method returns
     * or a field holds leaves with them, see {@link HeapView#leaving}.
     *
     * @return the value without objects
     */
    public Passed passed() {
        Set<StoredParam> s = stored;
        for (StoredParam sp : stored) {
            if (!sp.anyObject() && !onReceiverOnly(sp)) {
                final List<StoredParam> mapped = new ArrayList<>(stored.size());
                for (StoredParam p : stored) {
                    mapped.add(onReceiverOnly(p) ? p : p.ofAnyObject());
                }
                s = OrderedSet.copyOf(mapped, STORED_ORDER);
                break;
            }
        }
        return new Passed(consts, completeness, params, s, selectors, causes);
    }

    private static boolean onReceiverOnly(StoredParam p) {
        return p.objects().equals(List.of(RECEIVER)) || p.readOn() != null;
    }

    /**
     * The value, also referring to an object, as complete as it was: e.g. what a call to an exact
     * method returns, which is the method's summary and the object the call returns.
     *
     * @param ref the object
     * @return the value with the object
     */
    /**
     * The value read from another artifact, its causes where a value was lost there reported as one
     * at the call or read in this one, through all of them: the place in this
     * artifact's code is what its reader can act on. Objects created there stay as they are.
     *
     * @param kind how it's reported here, {@link Cause#CALL} or {@link Cause#FIELD}
     * @param detail the method called or the field read
     * @param method the calling or reading method
     * @param line the instruction's source line
     * @return the value, {@code this} if no cause is lost there
     */
    AVal reportedAt(Cause kind, String detail, String method, int line) {
        List<Unknown> lost = null;
        for (Unknown u : causes) {
            if (u.kind() != Cause.OBJECT) {
                if (lost == null) {
                    lost = new ArrayList<>(causes.size());
                }
                lost.add(u);
            }
        }
        if (lost == null) {
            return this;
        }
        final List<Unknown> reported = new ArrayList<>(causes.size() - lost.size() + 1);
        for (Unknown u : causes) {
            if (u.kind() == Cause.OBJECT) {
                reported.add(u);
            }
        }
        reported.add(Unknown.of(kind, detail, method, line, lost));
        return new AVal(consts, completeness, params, stored, objects, selectors, OrderedSet.copyOf(reported, CAUSE_ORDER),
                splitWith(v -> v.reportedAt(kind, detail, method, line)));
    }

    AVal withObject(Ref ref) {
        return objects.contains(ref) ? this
                : new AVal(consts, completeness, params, stored,
                        OrderedSet.union(objects, OrderedSet.of(ref, REF_ORDER), REF_ORDER, Integer.MAX_VALUE),
                        selectors, causes, split);
    }

    /**
     * The value as stored into a field or an array, where methods other than the storing one read
     * it: the storing method's parameters become its stored parameters, what's read on its receiver
     * says whose receiver that is, and the receiver itself isn't kept, only objects created at sites.
     *
     * @param method the storing method, {@code owner.name+descriptor}
     * @param intoItself whether it's stored into a field of the storing method's receiver: what's read
     *        on that is of the object the field is read on
     * @return the value, no longer in the storing method's terms
     */
    AVal storedBy(String method, boolean intoItself) {
        if (split != null) {
            return withSplit(null).storedBy(method, intoItself);
        }
        if (params == 0 && stored.isEmpty() && onlyCreated()) {
            return this;
        }
        final Set<StoredParam> own = new HashSet<>();
        for (int p = 0; p < MAX_PARAMS; p++) {
            if ((params & (1L << p)) != 0) {
                own.add(new StoredParam(method, p));
            }
        }
        final Set<StoredParam> kept = new HashSet<>();
        for (StoredParam p : stored) {
            kept.add(intoItself && p.objects().contains(RECEIVER) ? p.ofAnyObject() : p.outOf(method));
        }
        final Set<StoredParam> all = union(ordered(kept), own);
        final boolean dropped = all.size() < kept.size() + own.size();
        return new AVal(consts, dropped ? completeness.max(Completeness.OPEN) : completeness, 0, all,
                createdObjects().objects(),
                0, dropped ? causes(causes, Set.of(TOO_MANY_STORED)) : causes);
    }

    private boolean onlyCreated() {
        for (Ref r : objects) {
            if (!(r instanceof Created)) {
                return false;
            }
        }
        return true;
    }

    /**
     * The value's objects created at sites, without the receiver, e.g. for what a map holds.
     *
     * @return the value referring to those objects only, open
     */
    AVal createdObjects() {
        final List<Ref> created = new ArrayList<>(objects.size());
        for (Ref r : objects) {
            if (r instanceof Created) {
                created.add(r);
            }
        }
        return new AVal(Set.of(), Completeness.OPEN, 0, Set.of(), OrderedSet.copyOf(created, REF_ORDER), 0,
                causes.isEmpty() ? OrderedSet.of(Unknown.of(Cause.OBJECT, "object", null, -1), CAUSE_ORDER) : causes);
    }

    /**
     * Whether the value may be too many constants to track.
     *
     * @return {@code true} if {@link Completeness#TOO_MANY}
     */
    public boolean anyConst() {
        return completeness == Completeness.TOO_MANY;
    }

    /**
     * Whether the value may be the enclosing method's receiver.
     *
     * @return {@code true} if its objects hold {@link #RECEIVER}
     */
    public boolean mayBeThis() {
        return objects.contains(RECEIVER);
    }

    /**
     * Whether what's stored into a field may be of different objects: several constants, or one and
     * something unknown.
     */
    boolean mayDifferByObject() {
        return anyConst() || consts.size() > 1 || !consts.isEmpty() && completeness != Completeness.EXACT;
    }

    /**
     * Whether the value may be an object created at a site.
     *
     * @return {@code true} if its objects hold one
     */
    public boolean hasCreated() {
        for (Ref r : objects) {
            if (r instanceof Created) {
                return true;
            }
        }
        return false;
    }

    /**
     * Whether the value may be the object a site creates.
     *
     * @param site the site's id
     * @return {@code true} if it may
     */
    public boolean createdAt(int site) {
        for (Ref r : objects) {
            if (r instanceof Created c && c.site() == site) {
                return true;
            }
        }
        return false;
    }

    /**
     * The sites creating the objects the value may be, as detection's object graph knows objects:
     * by the id of the site creating them.
     *
     * @return the site ids, ascending
     */
    public Set<Integer> createdSites() {
        if (objects.isEmpty()) {
            return Set.of();
        }
        final List<Integer> sites = new ArrayList<>(objects.size());
        for (Ref r : objects) {
            if (r instanceof Created c) {
                sites.add(c.site());
            }
        }
        return OrderedSet.copyOf(sites, Comparator.naturalOrder());
    }

    /**
     * The constant, if the value is exactly one.
     *
     * @return the single constant value, or {@code null} if there are none or several
     */
    public Object single() {
        return consts.size() == 1 ? consts.iterator().next() : null;
    }

    /** Whether the value may also be something nothing is known about, or of too many constants to say. */
    boolean mayBeUnknown() {
        // not by the completeness alone: an object the program creates is open, too, as it's no constant
        return completeness == Completeness.TOO_MANY || completeness == Completeness.OPEN && !causes.isEmpty() && !orOnlyNull();
    }

    /** Whether all it may be besides what's known is {@code null}. */
    boolean orOnlyNull() {
        return onlyNull(causes);
    }

    /** Whether there are reasons, all of them {@code null}. */
    static boolean onlyNull(Set<Unknown> causes) {
        for (Unknown u : causes) {
            if (!u.isNull()) {
                return false;
            }
        }
        return !causes.isEmpty();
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
        final boolean any = anyConst() || o.anyConst();
        final boolean sameConsts = any ? anyConst() : consts.containsAll(o.consts);
        final boolean sameObjects = objects.containsAll(o.objects);
        final boolean sameParams = (params | o.params) == params;
        final boolean sameStored = stored.containsAll(o.stored)
                || stored.size() >= MAX_STORED && completeness != Completeness.EXACT;
        final boolean sameCompleteness = completeness.compareTo(o.completeness) >= 0;
        final boolean sameSelectors = (selectors | o.selectors) == selectors;
        Set<Unknown> u = causes(causes, o.causes);
        final Split sp = merge(this, o);
        if (sameConsts && sameObjects && sameParams && sameStored && sameCompleteness && sameSelectors && u == causes
                && sp == split) {
            return this;
        }
        Completeness k = completeness.max(o.completeness);
        Set<Object> c;
        if (any) {
            c = Set.of();
        } else {
            c = OrderedSet.union(consts, o.consts, ORDER, Integer.MAX_VALUE);
            if (c.size() > MAX_CONSTS) {
                c = Set.of();
                k = Completeness.TOO_MANY;
                u = causes(u, OrderedSet.of(TOO_MANY_CONSTANTS, CAUSE_ORDER));
            }
        }
        final Set<StoredParam> s = union(stored, o.stored);
        if (s.size() == MAX_STORED && OrderedSet.exceeds(stored, o.stored, MAX_STORED)) {
            // stored parameters left out: the value may be what they'd give
            k = k.max(Completeness.OPEN);
            u = causes(u, OrderedSet.of(TOO_MANY_STORED, CAUSE_ORDER));
        }
        return new AVal(c, k, params | o.params, s, OrderedSet.union(objects, o.objects, REF_ORDER, Integer.MAX_VALUE),
                selectors | o.selectors, u, sp);
    }

    /**
     * Unites causes, keeping at most {@value #MAX_CAUSES}, the first in their order, and {@link
     * #TOO_MANY_CAUSES} besides if any was left out, here or before: the first of a union are the
     * first of the firsts, so the result is the same whatever order values merge in.
     *
     * @param a causes
     * @param b others
     * @return {@code a} if {@code b} adds nothing to it
     */
    static Set<Unknown> causes(Set<Unknown> a, Set<Unknown> b) {
        if (b.isEmpty() || a == b) {
            return a;
        }
        final boolean markA = a.contains(TOO_MANY_CAUSES);
        final Set<Unknown> ra = markA ? without(a, TOO_MANY_CAUSES) : a;
        final Set<Unknown> rb = b.contains(TOO_MANY_CAUSES) ? without(b, TOO_MANY_CAUSES) : b;
        final boolean mark;
        final Set<Unknown> u;
        if (samePlaceOtherVia(ra, rb)) {
            // Must be here, where every merge of causes passes: a value lost in another artifact
            // is one cause at the call, through every place it was lost there (reportedAt), and a
            // method's summary joins what each interpretation saw, so a cause made while the other
            // artifact's summary was smaller would otherwise stay beside the one made after.
            final Set<Unknown> f = foldVia(ra, rb);
            mark = markA || rb != b || f.size() > MAX_CAUSES;
            u = f.size() > MAX_CAUSES ? OrderedSet.copyOf(new ArrayList<>(f).subList(0, MAX_CAUSES), CAUSE_ORDER) : f;
            if (u.equals(ra) && mark == markA) {
                return a;
            }
        } else {
            mark = markA || rb != b || OrderedSet.exceeds(ra, rb, MAX_CAUSES);
            u = OrderedSet.union(OrderedSet.copyOf(ra, CAUSE_ORDER), rb, CAUSE_ORDER, MAX_CAUSES);
            if (u == ra && mark == markA) {
                return a;
            }
        }
        if (!mark) {
            return u;
        }
        final List<Unknown> kept = new ArrayList<>(u);
        kept.add(TOO_MANY_CAUSES);
        return OrderedSet.copyOf(kept, CAUSE_ORDER);
    }

    /** Whether a cause of {@code b} is at the place of one of {@code a}, lost through other places. */
    private static boolean samePlaceOtherVia(Set<Unknown> a, Set<Unknown> b) {
        for (Unknown y : b) {
            if (y.via() != null) {
                for (Unknown x : a) {
                    if (x.via() != null && x != y && samePlace(x, y)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private static boolean samePlace(Unknown x, Unknown y) {
        return x.kind() == y.kind() && x.line() == y.line() && Objects.equals(x.detail(), y.detail())
                && Objects.equals(x.method(), y.method());
    }

    /** The union of two sets of causes, those at one place lost through others made one, through all. */
    private static Set<Unknown> foldVia(Set<Unknown> a, Set<Unknown> b) {
        final List<Unknown> out = new ArrayList<>(a);
        for (Unknown y : b) {
            int k = -1;
            if (y.via() != null) {
                for (int i = 0; i < out.size() && k < 0; i++) {
                    if (out.get(i).via() != null && samePlace(out.get(i), y)) {
                        k = i;
                    }
                }
            }
            if (k < 0) {
                out.add(y);
            } else {
                final Unknown x = out.get(k);
                out.set(k, Unknown.of(x.kind(), x.detail(), x.method(), x.line(),
                        OrderedSet.union(x.via(), y.via(), CAUSE_ORDER, Integer.MAX_VALUE)));
            }
        }
        return OrderedSet.copyOf(out, CAUSE_ORDER);
    }

    private static Set<Unknown> without(Set<Unknown> s, Unknown u) {
        final List<Unknown> rest = new ArrayList<>(s);
        rest.remove(u);
        return OrderedSet.copyOf(rest, CAUSE_ORDER);
    }

    /**
     * Unites stored parameters, keeping at most {@value #MAX_STORED}, the first in their order, so
     * the result is the same whatever order values merge in. A caller keeping the result marks the
     * value open when some were left out.
     */
    static Set<StoredParam> union(Set<StoredParam> a, Set<StoredParam> b) {
        return OrderedSet.union(OrderedSet.copyOf(a, STORED_ORDER), b, STORED_ORDER, MAX_STORED);
    }

    /**
     * Stored parameters in their order.
     *
     * @param stored the stored parameters
     * @return an ordered copy
     */
    static Set<StoredParam> ordered(Collection<StoredParam> stored) {
        return OrderedSet.copyOf(stored, STORED_ORDER);
    }

    /**
     * Objects in their order.
     *
     * @param refs the objects
     * @return an ordered copy
     */
    static List<Ref> sorted(Collection<Ref> refs) {
        return List.copyOf(OrderedSet.copyOf(refs, REF_ORDER));
    }
}
