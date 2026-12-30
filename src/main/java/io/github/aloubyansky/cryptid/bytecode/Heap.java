package io.github.aloubyansky.cryptid.bytecode;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.function.IntFunction;
import java.util.function.IntPredicate;

import io.github.aloubyansky.cryptid.bytecode.AVal.PendingKey;
import io.github.aloubyansky.cryptid.bytecode.AVal.Ref;
import io.github.aloubyansky.cryptid.bytecode.AVal.Table;

/**
 * The objects of one analysis, as the interpretations of its methods gave them: where they come
 * from ({@link Origin}), what exact methods return, and what maps hold under which keys, by
 * contract. {@link Analyzer} adds to it what each interpretation gives, once it's done; {@link
 * HeapView} follows the objects.
 *
 * <p>
 * What it holds grows over the fixpoint's rounds, from nothing, as field values and returned
 * constants do; its {@link Tracker} hears what each interpretation reads of it and what changes
 * in it, so that only the methods a change reaches are interpreted again. Sites' ids are the
 * program's ({@link SiteIds}); those of pending keys are the analysis's own, and mean nothing in
 * another.
 */
final class Heap {

    /**
     * A lookup whose key is a method's parameters, resolved where the method is called.
     *
     * @param lookup the lookup's site id, -1 for one in another artifact
     * @param table what the map of a lookup in another artifact holds, else {@code null}
     */
    record Pending(int lookup, Table table, String method, long params) {
    }

    private static final int FIRST_PENDING = -2;

    /** method -> what it returns, for the exact methods */
    private final Function<String, AVal> returns;
    /** Site -> what the latest interpretation of its method gave of it. */
    private final Map<Integer, Origin> origins = new HashMap<>();
    /** Exact method -> the origins of the objects it may return, in its own and callees' terms. */
    private final Map<String, Set<Integer>> returnedObjects = new HashMap<>();
    /** Map object -> key -> what was stored under it. */
    private final Map<Integer, Map<Object, AVal>> mapEntries = new HashMap<>();
    /** Map object -> what was stored under keys that aren't known. */
    private final Map<Integer, AVal> mapAnyKey = new HashMap<>();
    /** Whether a site is in the analysis; other artifacts' are of objects created there. */
    private final IntPredicate own;
    /** The method a site is in. */
    private final IntFunction<String> methodOf;
    private final Map<Pending, Integer> pendingIds = new HashMap<>();
    private final Map<Integer, Pending> pendings = new HashMap<>();
    /** Lookup with a key that is a method's parameters -> what its map holds, as last read. */
    private final Map<Integer, Table> tables = new HashMap<>();
    /** Array allocation site -> what its creating method stored into its elements, any index, parameters as stored. */
    private final Map<Integer, AVal> elements = new HashMap<>();
    /**
     * Array allocation sites other code than the creating method may write: they left a method
     * other than into a private field, or a method other than the creating one wrote them.
     */
    private final Set<Integer> leaked = new HashSet<>();
    /**
     * Method -> its field reads on objects of unknown origin, {@code method#index}, as its latest interpretation finds them.
     */
    private final Map<String, Set<String>> unknownOriginReads = new HashMap<>();

    /**
     * While above 0, a constant-bound specialization or a question reads what the analysis found:
     * its reads of unknown origin don't count, and no method is waited for.
     */
    int frozen;

    /** The objects as all methods' interpretations gave them. */
    private final HeapView published = new HeapView(this, Map.of());

    /**
     * Creates the heap of an analysis.
     *
     * @param returns what an exact method returns so far, or {@code null}
     * @param tracker hears what's read and what changes
     * @param own whether a site is in the analysis
     * @param methodOf the method a site of the analysis is in
     */
    Heap(Function<String, AVal> returns, Tracker tracker, IntPredicate own, IntFunction<String> methodOf) {
        this.methodOf = methodOf;
        this.own = own;
        this.returns = returns;
        this.tracker = tracker;
    }

    /**
     * Forgets a method's reads of unknown origin, before it's interpreted again: they're counted
     * as its latest interpretation finds them.
     */
    void forget(String method) {
        unknownOriginReads.remove(method);
    }

    /**
     * What interpretations read of the heap, and what changes in it: the analysis re-interprets a
     * method only when something it read changed.
     */
    interface Tracker {
        /** Something of a kind, by id, was read. */
        void read(int kind, int id);

        /** Something of a kind, by name, was read. */
        void read(int kind, String name);

        /** Something of a kind, by id, changed. */
        void changed(int kind, int id);

        /** Something of a kind, by name, changed. */
        void changed(int kind, String name);
    }

    /** What's recorded about an origin, by its site id: an allocation, a call's result, a lookup. */
    static final int ORIGIN = 4;
    /** A map's entries, by its allocation site. */
    static final int MAP = 5;
    /** An array's elements and whether it leaked, by its allocation site. */
    static final int ARRAY = 6;
    /** The objects an exact method returns, by the method. */
    static final int OBJECTS = 7;

    private final Tracker tracker;

    /** The objects as all methods' interpretations gave them. */
    HeapView published() {
        return published;
    }

    /**
     * Makes what an interpretation found of its method's sites what all see, reporting what differs
     * from what its previous one did.
     *
     * @param found site -> what's known of it
     */
    void publish(Map<Integer, Origin> found) {
        for (Map.Entry<Integer, Origin> e : found.entrySet()) {
            if (!e.getValue().equals(origins.put(e.getKey(), e.getValue()))) {
                tracker.changed(ORIGIN, e.getKey());
            }
        }
    }

    /** What's published of a site, or {@code null}. */
    Origin origin(int site) {
        return origins.get(site);
    }

    /** Notes that what's known of a site is read. */
    void readOrigin(int site) {
        tracker.read(ORIGIN, site);
    }

    /** Whether a site is in the analysis: others are of objects created in other artifacts. */
    boolean owns(int site) {
        return own.test(site);
    }

    /** The method a site of the analysis is in. */
    String methodOf(int site) {
        return methodOf.apply(site);
    }

    /** What an exact method returns so far, or {@code null}. */
    AVal returnOf(String method) {
        return returns.apply(method);
    }

    /**
     * The number of a method's field reads on objects of unknown origin, as its latest
     * interpretation finds them.
     */
    int unknownOriginReads(String method) {
        final Set<String> reads = unknownOriginReads.get(method);
        return reads == null ? 0 : reads.size();
    }

    void unknownOriginRead(String method, String at) {
        if (frozen == 0) {
            unknownOriginReads.computeIfAbsent(method, m -> new HashSet<>()).add(at);
        }
    }

    /**
     * Records a store into the arrays a value may be. What the creating method stores is their
     * elements' value; a store by another method makes them leaked, see {@link HeapView#element}.
     *
     * @param array the array
     * @param element what is stored, parameters as stored
     * @param method the storing method
     */
    void arrayStore(AVal array, AVal element, String method) {
        for (int a : published.arraysIn(array)) {
            if (method.equals(methodOf(a)) ? merge(elements, a, element) : leaked.add(a)) {
                tracker.changed(ARRAY, a);
            }
        }
    }

    /** Records arrays that left a method for where code outside the analysis may write their elements. */
    void leaked(Set<Integer> arrays) {
        for (int a : arrays) {
            if (leaked.add(a)) {
                tracker.changed(ARRAY, a);
            }
        }
    }

    /** What an array's creating method stored into its elements. */
    AVal elements(int array) {
        tracker.read(ARRAY, array);
        return elements.getOrDefault(array, AVal.NONE);
    }

    /** Whether other code than an array's creating method may write its elements; read with {@link #elements}. */
    boolean leaked(int array) {
        return leaked.contains(array);
    }

    /**
     * Records a put into the maps a receiver may be: the value's objects under each constant of
     * the key, or under any key if the key isn't known.
     */
    void put(AVal receiver, AVal key, AVal value) {
        if (!value.hasCreated()) {
            return;
        }
        final AVal stored = value.createdObjects();
        for (int map : published.allocationsOf(receiver)) {
            boolean changed = false;
            if (key.consts().isEmpty() || key.anyConst()) {
                changed = merge(mapAnyKey, map, stored);
            } else {
                final Map<Object, AVal> entries = mapEntries.computeIfAbsent(map, k -> new HashMap<>());
                for (Object k : key.consts()) {
                    changed |= merge(entries, k, stored);
                }
            }
            if (changed) {
                tracker.changed(MAP, map);
            }
        }
    }

    /** Records the objects an exact method returns. */
    void returned(String method, AVal returned) {
        if (!returned.hasCreated()) {
            return;
        }
        final Set<Integer> objects = returnedObjects.computeIfAbsent(method, k -> new HashSet<>());
        for (Ref o : returned.objects()) {
            if (o instanceof AVal.Created c && objects.add(c.site())) {
                tracker.changed(OBJECTS, method);
            }
        }
    }

    /** The origins of the objects an exact method may return, by site. */
    Set<Integer> returnedObjects(String method) {
        return returnedObjects.getOrDefault(method, Set.of());
    }

    /** Notes that the objects an exact method returns are read. */
    void readObjects(String method) {
        tracker.read(OBJECTS, method);
    }

    /**
     * What a map holds under constant keys.
     *
     * @param map the map's allocation site
     * @return key -> the objects stored under it
     */
    Map<Object, AVal> entries(int map) {
        tracker.read(MAP, map);
        return mapEntries.getOrDefault(map, Map.of());
    }

    /** What a map holds under keys that aren't known, or {@code null}; read with {@link #entries}. */
    AVal anyKey(int map) {
        return mapAnyKey.get(map);
    }

    /** The key standing for a lookup resolved where its method is called. */
    PendingKey pendingKey(Pending pending) {
        return new PendingKey(pendingIds.computeIfAbsent(pending, k -> {
            final int id = FIRST_PENDING - pendings.size();
            pendings.put(id, k);
            return id;
        }));
    }

    Pending pending(PendingKey key) {
        return pendings.get(key.id());
    }

    /** What the map of a pending lookup holds, as last read, or {@code null}. */
    Table tableOf(Pending pending) {
        return pending.table() != null ? pending.table() : tables.get(pending.lookup());
    }

    /** Keeps what the map of a lookup in this analysis holds. */
    void table(int lookup, Table table) {
        tables.put(lookup, table);
    }

    private static <K> boolean merge(Map<K, AVal> map, K key, AVal value) {
        final AVal prev = map.get(key);
        final AVal merged = prev == null ? value : prev.merge(value);
        if (prev == null || merged != prev) {
            map.put(key, merged);
            return true;
        }
        return false;
    }
}
