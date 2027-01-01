package io.github.aloubyansky.cryptid.bytecode;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.IntFunction;

import io.github.aloubyansky.cryptid.bytecode.AVal.PendingKey;
import io.github.aloubyansky.cryptid.bytecode.AVal.Ref;

/**
 * The objects of one analysis, as the interpretations of its methods gave them: where they come
 * from ({@link Origin}), what exact methods return, and what maps hold under which keys, by
 * contract. {@link Analyzer} adds to it what each interpretation gives, once it's done; {@link
 * HeapView} follows the objects, reading it through {@link Reads}.
 *
 * <p>
 * What it holds grows over the fixpoint's rounds, from nothing, as field values and returned
 * constants do; its {@link Changes} hears what changes in it, so that only the methods a change
 * reaches are interpreted again. Sites' ids are the
 * program's ({@link SiteIds}); those of pending keys are the analysis's own, and mean nothing in
 * another.
 */
final class Heap {

    /**
     * A lookup whose key is a method's parameters, resolved where the method is called.
     *
     * @param lookup the lookup's site id
     * @param method the method it's in
     * @param params the parameters the key is, one bit each
     */
    record Pending(int lookup, String method, long params) {
    }

    /** What a method stores into, as all its readers see it. */
    sealed interface Target {
    }

    /** A field, of any object or static. */
    record Field(String name) implements Target {
    }

    /** An array's elements, as the method creating it stores them. */
    record Elements(int array) implements Target {
    }

    /** An array other code than the method creating it may write. */
    record Leak(int array) implements Target {
    }

    /** A map's entry, {@code null} for a key that isn't known. */
    record Entry(int map, Object key) implements Target {
    }

    private static final int FIRST_PENDING = -2;

    /** Method -> what its latest interpretation stores. */
    private final Map<String, Map<Target, AVal>> stored = new HashMap<>();
    /** The same, by what's stored into: what that holds is all of these, whatever order they came in. */
    private final Map<Target, Map<String, AVal>> storing = new HashMap<>();
    /** Field, {@code owner.name} -> what it holds, over all objects. */
    private final Map<String, AVal> fields = new HashMap<>();
    /** Site -> what the latest interpretation of its method gave of it. */
    private final Map<Integer, Origin> origins = new HashMap<>();
    /** Exact method -> the origins of the objects it may return, in its own and callees' terms. */
    private final Map<String, Set<Integer>> returnedObjects = new HashMap<>();
    /** Map object -> key -> what was stored under it. */
    private final Map<Integer, Map<Object, AVal>> mapEntries = new HashMap<>();
    /** Map object -> what was stored under keys that aren't known. */
    private final Map<Integer, AVal> mapAnyKey = new HashMap<>();
    /** The method a site is in. */
    private final IntFunction<String> methodOf;
    private final Map<Pending, Integer> pendingIds = new HashMap<>();
    private final Map<Integer, Pending> pendings = new HashMap<>();
    /** Array allocation site -> what its creating method stored into its elements, any index, parameters as stored. */
    private final Map<Integer, AVal> elements = new HashMap<>();
    /**
     * Array allocation sites other code than the creating method may write: they left a method
     * other than into a private field, or a method other than the creating one wrote them.
     */
    private final Set<Integer> leaked = new HashSet<>();

    /**
     * Creates the heap of an analysis.
     *
     * @param changes hears what changes
     * @param methodOf the method a site of the analysis is in
     */
    Heap(Changes changes, IntFunction<String> methodOf, LimitMeter limits) {
        this.changes = changes;
        this.methodOf = methodOf;
        this.limits = limits;
    }

    /** Hears what changes: the methods that read it are interpreted again. */
    interface Changes {
        /** Something of a kind, by id, changed. */
        void changed(int kind, int id);

        /** Something of a kind, by name, changed. */
        void changed(int kind, String name);
    }

    /** What a field holds. */
    static final int FIELD = 1;
    /** What's recorded about an origin, by its site id: an allocation, a call's result, a lookup. */
    static final int ORIGIN = 4;
    /** A map's entries, by its allocation site. */
    static final int MAP = 5;
    /** An array's elements and whether it leaked, by its allocation site. */
    static final int ARRAY = 6;
    /** The objects an exact method returns, by the method. */
    static final int OBJECTS = 7;

    private final Changes changes;
    private final LimitMeter limits;

    /**
     * Makes what an interpretation found of its method's sites what all see, reporting what differs
     * from what its previous one did.
     *
     * @param found site -> what's known of it
     */
    void publish(Map<Integer, Origin> found) {
        for (Map.Entry<Integer, Origin> e : found.entrySet()) {
            if (!e.getValue().equals(origins.put(e.getKey(), e.getValue()))) {
                changes.changed(ORIGIN, e.getKey());
            }
        }
    }

    /** What's published of a site, or {@code null}. */
    Origin origin(int site) {
        return origins.get(site);
    }

    /** The method a site is in. */
    String methodOf(int site) {
        return methodOf.apply(site);
    }

    /**
     * Makes what a method's latest interpretation stores what all see, in place of what the one before
     * stored: what was stored knowing less is gone, unless other methods store it, too.
     *
     * @param method the method
     * @param now what it stores
     * @param keep whether what it stored before stays, too
     */
    void store(String method, Map<Target, AVal> now, boolean keep) {
        final Map<Target, AVal> before = stored.getOrDefault(method, Map.of());
        if (keep) {
            before.forEach((t, v) -> now.merge(t, v, (n, b) -> b.merge(n, limits)));
        }
        stored.put(method, now);
        now.forEach((t, v) -> {
            if (!v.equals(before.get(t))) {
                storing.computeIfAbsent(t, k -> new TreeMap<>()).put(method, v);
                set(t);
            }
        });
        for (Target t : before.keySet()) {
            if (!now.containsKey(t)) {
                storing.get(t).remove(method);
                set(t);
            }
        }
    }

    /** Has something hold what the methods store into it. */
    private void set(Target target) {
        AVal all = null;
        for (AVal v : storing.get(target).values()) {
            all = all == null ? v : all.merge(v, limits);
        }
        if (target instanceof Field f) {
            if (replaced(fields, f.name(), all)) {
                changes.changed(FIELD, f.name());
            }
        } else if (target instanceof Elements e) {
            if (replaced(elements, e.array(), all)) {
                changes.changed(ARRAY, e.array());
            }
        } else if (target instanceof Leak l) {
            if (all == null ? leaked.remove(l.array()) : leaked.add(l.array())) {
                changes.changed(ARRAY, l.array());
            }
        } else if (target instanceof Entry e) {
            if (e.key() == null ? replaced(mapAnyKey, e.map(), all)
                    : replaced(mapEntries.computeIfAbsent(e.map(), k -> new HashMap<>()), e.key(), all)) {
                changes.changed(MAP, e.map());
            }
        }
    }

    /** Sets a value, {@code null} for none; whether it's another than before. */
    private static <K> boolean replaced(Map<K, AVal> values, K key, AVal value) {
        return !Objects.equals(value, value == null ? values.remove(key) : values.put(key, value));
    }

    /** What's stored into a field in any object, {@code null} if nothing is. */
    AVal field(String field) {
        return fields.get(field);
    }

    /** What an array's creating method stored into its elements. */
    AVal elements(int array) {
        return elements.getOrDefault(array, AVal.NONE);
    }

    /** Whether other code than an array's creating method may write its elements; read with {@link #elements}. */
    boolean leaked(int array) {
        return leaked.contains(array);
    }

    /**
     * Records the objects an exact method returns, in place of those it returned before.
     *
     * @param method the method
     * @param returned what it returns
     * @param keep whether those it returned before stay, too
     */
    void returned(String method, AVal returned, boolean keep) {
        final Set<Integer> before = returnedObjects.getOrDefault(method, Set.of());
        if (before.isEmpty() && !returned.hasCreated()) {
            return;
        }
        final Set<Integer> now = new HashSet<>();
        for (Ref o : returned.objects()) {
            if (o instanceof AVal.Created c) {
                now.add(c.site());
            }
        }
        if (keep) {
            now.addAll(before);
        }
        if (!now.equals(before)) {
            returnedObjects.put(method, now);
            changes.changed(OBJECTS, method);
        }
    }

    /** The origins of the objects an exact method may return, by site. */
    Set<Integer> returnedObjects(String method) {
        return returnedObjects.getOrDefault(method, Set.of());
    }

    /**
     * What a map holds under constant keys.
     *
     * @param map the map's allocation site
     * @return key -> the objects stored under it
     */
    Map<Object, AVal> entries(int map) {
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

}
