package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.function.IntFunction;
import java.util.function.IntPredicate;
import java.util.function.UnaryOperator;

import io.github.aloubyansky.cryptid.bytecode.AVal.Alloc;
import io.github.aloubyansky.cryptid.bytecode.AVal.PendingKey;
import io.github.aloubyansky.cryptid.bytecode.AVal.Ref;
import io.github.aloubyansky.cryptid.bytecode.AVal.Row;
import io.github.aloubyansky.cryptid.bytecode.AVal.Table;

/**
 * The objects of one analysis, as {@link Analyzer} interprets its methods: where they're created,
 * what exact methods return, and what maps hold under which keys, by contract. It answers what a
 * field read on a receiver gives (see {@code docs/heap-abstraction.md}):
 *
 * <ul>
 * <li>on objects of known allocation sites, the field's stored parameters tagged with those
 * objects, which resolve through the calls that created and set them up;
 * <li>on {@code this}, tagged with the receiver, which a call to an exact method, e.g. a getter,
 * replaces with the call's receiver objects;
 * <li>on what a map lookup returns, the objects stored under its key; for a key that is a
 * method's parameters, a pending key, resolved where the method is called;
 * <li>on objects that only opaque calls return, nothing, counted as a read of unknown origin.
 * </ul>
 *
 * <p>
 * What it learns grows over the fixpoint's rounds, from nothing, as field values and returned
 * constants do; its {@link Tracker} hears what each interpretation reads of it and what changes
 * in it, so that only the methods a change reaches are interpreted again. Sites' ids are the
 * program's ({@link SiteIds}); those of pending keys are the analysis's own, and mean nothing in
 * another.
 */
final class Heap {

    /** A map lookup: the map, and the key, in the terms of the method making it. */
    private record Lookup(String method, AVal map, AVal key) {
    }

    /** The maps of a lookup, as far as found, and whether finding them needed them. */
    private static final class FoundMaps {
        List<Integer> maps = List.of();
        boolean asked;
    }

    /**
     * A lookup whose key is a method's parameters, resolved where the method is called.
     *
     * @param lookup the lookup's site id, -1 for one in another artifact
     * @param table what the map of a lookup in another artifact holds, else {@code null}
     */
    private record Pending(int lookup, AVal.Table table, String method, long params) {
    }

    private static final int FIRST_PENDING = -2;

    /** method -> what it returns, for the exact methods */
    private final Function<String, AVal> returns;
    /** Ids of {@code new} sites. */
    private final Set<Integer> allocations = new HashSet<>();
    /** Id of a {@code new} site -> the class it allocates, internal name. */
    private final Map<Integer, String> allocated = new HashMap<>();
    /** Ids of calls returning an object from a method that isn't analyzed exactly, e.g. {@code Map.get}. */
    private final Set<Integer> opaqueResults = new HashSet<>();
    /** Ids of calls returning an object from a method analyzed exactly -> that method. */
    private final Map<Integer, String> exactResults = new HashMap<>();
    /** Ids of calls to methods returning their receiver, e.g. a builder's setter -> the receiver. */
    private final Map<Integer, AVal> receiverResults = new HashMap<>();
    /** Ids of calls to exact methods -> their arguments, as merged over the call's interpretations. */
    private final Map<Integer, AVal[]> exactCallArgs = new HashMap<>();
    /** Exact method -> the origins of the objects it may return, in its own and callees' terms. */
    private final Map<String, Set<Integer>> returnedObjects = new HashMap<>();
    /** Map object -> key -> what was stored under it. */
    private final Map<Integer, Map<Object, AVal>> mapEntries = new HashMap<>();
    /** Map object -> what was stored under keys that aren't known. */
    private final Map<Integer, AVal> mapAnyKey = new HashMap<>();
    /** Ids of calls to methods of other artifacts -> their known returned allocated classes. */
    private final Map<Integer, Set<String>> externalResultTypes = new HashMap<>();
    /** Ids of calls to methods of other artifacts -> the objects they return, see {@link AVal.Passed#objects}. */
    private final Map<Integer, Set<Ref>> externalObjects = new HashMap<>();
    /** Whether a site is in the analysis; other artifacts' are of objects created there. */
    private final IntPredicate own;
    /** The method a site is in. */
    private final IntFunction<String> methodOf;
    /** Ids of calls to a map's get -> the lookup. */
    private final Map<Integer, Lookup> lookups = new HashMap<>();
    /** The maps found so far of the lookups {@link #mapsOf} is finding them for, one within another. */
    private final Map<Integer, FoundMaps> findingMaps = new HashMap<>();
    private final Map<Pending, Integer> pendingIds = new HashMap<>();
    private final Map<Integer, Pending> pendings = new HashMap<>();
    /** Lookup with a key that is a method's parameters -> what its map holds, as last read. */
    private final Map<Integer, AVal.Table> tables = new HashMap<>();
    /** Array allocation site -> what its creating method stored into its elements, any index, parameters as stored. */
    private final Map<Integer, AVal> elements = new HashMap<>();
    /** Array allocation site -> the method creating it. */
    private final Map<Integer, String> arrayCreators = new HashMap<>();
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
     * Creates the heap of an analysis.
     *
     * @param returns what an exact method returns so far, or {@code null}
     */
    /**
     * While above 0, the heap is read only: an interpretation specialized on constants reads what
     * the analysis found, without adding what holds only for those constants.
     */
    int frozen;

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
    /** Origins recorded by the interpretation under way, compared with {@link #committed} at its end. */
    private final Set<Integer> recorded = new HashSet<>();
    /** Origin -> what was recorded about it as of the latest interpretation of its method. */
    private final Map<Integer, Object> committed = new HashMap<>();

    /**
     * Ends an interpretation: what it recorded about calls, receivers and lookups, whose values
     * are merged over the interpretation's paths, is compared with what the previous one did, and
     * reported changed where different.
     */
    void commit() {
        for (int id : recorded) {
            final Object now = recordOf(id);
            if (!Objects.equals(now, committed.get(id))) {
                committed.put(id, now);
                tracker.changed(ORIGIN, id);
            }
        }
        recorded.clear();
    }

    /** What's recorded about an origin, as a value to compare. */
    private Object recordOf(int id) {
        final AVal[] args = exactCallArgs.get(id);
        return List.of(String.valueOf(exactResults.get(id)), args == null ? List.of() : Arrays.asList(args),
                opaqueResults.contains(id),
                Optional.ofNullable(receiverResults.get(id)), Optional.ofNullable(lookups.get(id)),
                Optional.ofNullable(externalResultTypes.get(id)), Optional.ofNullable(externalObjects.get(id)));
    }

    /**
     * The number of a method's field reads on objects of unknown origin, as its latest
     * interpretation finds them.
     */
    int unknownOriginReads(String method) {
        final Set<String> reads = unknownOriginReads.get(method);
        return reads == null ? 0 : reads.size();
    }

    private void unknownOriginRead(String method, String at) {
        if (frozen == 0) {
            unknownOriginReads.computeIfAbsent(method, m -> new HashSet<>()).add(at);
        }
    }

    /**
     * Records a {@code new} site.
     *
     * @param site its id
     * @param type the class it allocates, internal name
     */
    void allocation(int site, String type) {
        if (frozen > 0) {
            return;
        }
        if (allocations.add(site) | !type.equals(allocated.put(site, type))) {
            tracker.changed(ORIGIN, site);
        }
    }

    /**
     * Records an array creation: an object whose elements are one field, any index. A
     * multi-dimensional array's inner arrays aren't followed, so its elements are open.
     *
     * @param site its id
     * @param type the array's descriptor
     * @param dimensions how many dimensions it creates
     * @param method the method creating it
     */
    void arrayAllocation(int site, String type, int dimensions, String method) {
        if (frozen > 0) {
            return;
        }
        allocation(site, type);
        arrayCreators.put(site, method);
        if (dimensions > 1 && merge(elements, site,
                AVal.unknown(AVal.Unknown.of(AVal.Cause.OBJECT, "new " + type.substring(1), method, -1)))) {
            tracker.changed(ARRAY, site);
        }
    }

    /**
     * Records a store into the arrays a value may be. What the creating method stores is their
     * elements' value; a store by another method makes them leaked, see {@link #element}.
     *
     * @param array the array
     * @param element what is stored, parameters as stored
     * @param method the storing method
     */
    void arrayStore(AVal array, AVal element, String method) {
        if (frozen > 0) {
            return;
        }
        final Set<Integer> sites = new HashSet<>();
        arraySites(array, sites);
        for (int a : sites) {
            if (method.equals(arrayCreators.get(a)) ? merge(elements, a, element) : leaked.add(a)) {
                tracker.changed(ARRAY, a);
            }
        }
    }

    /**
     * Records the arrays a value may be as leaving a method on a path: passed to a call, which may
     * write their elements, e.g. {@code System.arraycopy}, returned, or stored where other code
     * reads them. Stored into a private field, the methods reading the field, all in the same
     * analysis, decide whether they leak; otherwise they're leaked.
     *
     * @param value the value leaving
     * @param intoPrivateField whether it's stored into a private field
     * @param left the arrays that left the method so far on the path
     * @return {@code left} with these arrays added
     */
    Set<Integer> leave(AVal value, boolean intoPrivateField, Set<Integer> left) {
        if (!value.hasCreated()) {
            return left;
        }
        Set<Integer> result = left;
        for (int a : allocationsOf(value)) {
            if (!arrayCreators.containsKey(a)) {
                continue;
            }
            if (!intoPrivateField && frozen == 0 && leaked.add(a)) {
                tracker.changed(ARRAY, a);
            }
            if (!result.contains(a)) {
                result = new HashSet<>(result);
                result.add(a);
            }
        }
        return result;
    }

    /**
     * What an element of the arrays a value may be holds: what the creating methods stored into
     * those created at known sites. Exact where it's read in the method creating the arrays before
     * they leave it on the path to the read, or elsewhere, reached through private fields, if no
     * other method writes them or lets them leave; otherwise open, as for an array of unknown
     * origin.
     *
     * @param array the array
     * @param method the reading method
     * @param left the arrays that left the reading method on the path to the read
     * @param cause why the element may be anything, if the array's value says nothing
     * @return the element's value
     */
    AVal element(AVal array, String method, Set<Integer> left, AVal.Unknown cause) {
        final Set<Integer> sites = new HashSet<>();
        boolean open = !arraySites(array, sites);
        AVal v = AVal.NONE;
        for (int a : sites) {
            tracker.read(ARRAY, a);
            v = v.merge(elements.getOrDefault(a, AVal.NONE));
            open |= method.equals(arrayCreators.get(a)) ? left.contains(a) : leaked.contains(a);
        }
        return open ? v.merge(AVal.unknown(List.of(array), cause)) : v;
    }

    /**
     * Collects the array allocation sites a value may be.
     *
     * @param sites the sites found
     * @return {@code false} if the value may also be an array not created at a known site
     */
    private boolean arraySites(AVal array, Set<Integer> sites) {
        boolean known = !array.mayBeThis() && array.params() == 0 && array.stored().isEmpty() && array.consts().isEmpty()
                && array.hasCreated();
        for (Ref o : array.objects()) {
            // each object on its own: one that an opaque call returns gives none
            final Set<Ref> found = new HashSet<>();
            if (!(o instanceof AVal.Created c) || !objects(c.site(), found, new HashSet<>(), null, v -> v, -2)
                    || found.isEmpty()) {
                known = false;
            }
            for (Ref f : found) {
                if (f instanceof Alloc a && arrayCreators.containsKey(a.site())) {
                    sites.add(a.site());
                } else {
                    known = false;
                }
            }
        }
        return known;
    }

    /**
     * The classes a receiver's objects are, if all of them are known: objects of known allocation
     * sites, as far as followed, and not the method's receiver or parameters.
     *
     * @param receiver the receiver
     * @return the allocated classes, or {@code null} if any of its objects isn't known
     */
    Set<String> allocatedTypes(AVal receiver) {
        if (receiver.mayBeThis() || !receiver.hasCreated() || !onlyAllocations(receiver)) {
            return null;
        }
        final Set<Ref> found = new HashSet<>();
        final Set<String> types = new HashSet<>();
        for (Ref o : receiver.objects()) {
            if (!objects(((AVal.Created) o).site(), found, new HashSet<>(), null, v -> v, -1, types)) {
                return null;
            }
        }
        for (Ref o : found) {
            final String t = o instanceof Alloc a ? allocated.get(a.site()) : null;
            if (t == null) {
                return null;
            }
            types.add(t);
        }
        return types.isEmpty() ? null : types;
    }

    /**
     * Whether a value is only objects the heap follows: no constant, parameter or stored
     * parameter, and no cause but an object created by {@code new}, or a receiver ({@code this}),
     * which receiver results follow and callers rule out where it's their own. The objects
     * followed from it tell what it may be only then: a field, a call, a lookup, a caught
     * exception or a lambda it may also be adds no object to follow, so its classes taken from
     * the allocations alone would leave out what those may be.
     *
     * @param v the value
     * @return {@code true} if every way it's known is an object the heap follows
     */
    static boolean onlyAllocations(AVal v) {
        if (!v.consts().isEmpty() || v.params() != 0 || !v.stored().isEmpty()) {
            return false;
        }
        for (AVal.Unknown u : v.causes()) {
            if (u.kind() != AVal.Cause.OBJECT || u.detail() == null
                    || !u.detail().startsWith("new ") && !u.detail().equals("this")) {
                return false;
            }
        }
        return true;
    }

    /**
     * The allocated classes of the objects an exact method returns, when every returned object has
     * a known allocated class; empty otherwise.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @return the internal class names, sorted, or empty if unknown
     */
    Set<String> returnedTypes(String method) {
        final Set<Integer> objs = returnedObjects.get(method);
        if (objs == null || objs.isEmpty()) {
            return Set.of();
        }
        final Set<Ref> found = new HashSet<>();
        final Set<String> types = new HashSet<>();
        for (int o : new ArrayList<>(objs)) {
            if (!objects(o, found, new HashSet<>(), null, v -> v, -1, types)) {
                return Set.of();
            }
        }
        for (Ref o : found) {
            final String t = o instanceof Alloc a ? allocated.get(a.site()) : null;
            if (t == null) {
                return Set.of();
            }
            types.add(t);
        }
        return types.isEmpty() ? Set.of() : OrderedSet.copyOf(types, Comparator.naturalOrder());
    }

    /**
     * Records the known allocated classes returned by a call to a method in another artifact.
     *
     * @param id the call's site id
     * @param types the returned internal class names, or empty if unknown
     */
    void externalResultTypes(int id, Set<String> types) {
        if (frozen > 0) {
            return;
        }
        if (types.isEmpty()) {
            if (externalResultTypes.remove(id) != null) {
                recorded.add(id);
            }
        } else {
            externalResultTypes.put(id, types);
            recorded.add(id);
        }
    }

    /**
     * Records the objects a call to a method of another artifact returns.
     *
     * @param id the call's site id
     * @param objects the objects, see {@link AVal.Passed#objects}
     * @param args the call's arguments, as merged over its interpretations
     */
    void externalObjects(int id, Set<Ref> objects, AVal[] args) {
        if (frozen > 0) {
            return;
        }
        externalObjects.put(id, objects);
        exactCallArgs.put(id, args);
        recorded.add(id);
    }

    /**
     * Records a call returning an object.
     *
     * @param id the call's site id
     * @param callee the method called
     * @param exact whether the call can only run that method
     * @param args the call's arguments, as merged over its interpretations
     */
    void callResult(int id, String callee, boolean exact, AVal[] args) {
        if (frozen > 0) {
            return;
        }
        if (exact) {
            exactResults.put(id, callee);
            exactCallArgs.put(id, args);
        } else {
            opaqueResults.add(id);
        }
        recorded.add(id);
    }

    /**
     * Records a call to a method that returns its receiver, e.g. a builder's {@code setProvider}:
     * its result is the receiver's objects.
     *
     * @param id the call's site id
     * @param receiver the call's receiver, as merged over its interpretations
     */
    void receiverResult(int id, AVal receiver) {
        if (frozen > 0) {
            return;
        }
        receiverResults.put(id, receiver);
        recorded.add(id);
    }

    /** Records a map lookup: a call to a map's get, by contract. */
    void lookup(int id, String method, AVal map, AVal key) {
        if (frozen > 0) {
            return;
        }
        lookups.put(id, new Lookup(method, map, key));
        recorded.add(id);
    }

    /**
     * Records a put into the maps a receiver may be: the value's objects under each constant of
     * the key, or under any key if the key isn't known.
     */
    void put(AVal receiver, AVal key, AVal value) {
        if (frozen > 0) {
            return;
        }
        if (!value.hasCreated()) {
            return;
        }
        final AVal stored = value.createdObjects();
        for (int map : allocationsOf(receiver)) {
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
        if (frozen > 0) {
            return;
        }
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

    /**
     * The allocation sites a value's objects created at sites may be, as far as followed.
     *
     * @param value the value
     * @return the allocation sites, ascending
     */
    List<Integer> allocationsOf(AVal value) {
        final Set<Ref> found = new HashSet<>();
        for (Ref o : value.objects()) {
            if (o instanceof AVal.Created c) {
                objects(c.site(), found, new HashSet<>(), null, v -> v, -2);
            }
        }
        final Set<Integer> sites = new HashSet<>();
        for (Ref o : found) {
            if (o instanceof Alloc a) {
                sites.add(a.site());
            }
        }
        final List<Integer> result = new ArrayList<>(sites);
        result.sort(null);
        return result;
    }

    /**
     * The maps a lookup may read. A map may itself come from the lookup, e.g. {@code m = (Map)
     * m.get(k)} in a loop going down nested maps: then what's found is what the lookup reads
     * next, until nothing new is.
     *
     * @param lookup the lookup's site id
     * @return the maps' allocation sites, ascending
     */
    private List<Integer> mapsOf(int lookup) {
        // Must be here: every way from a lookup back to itself asks for its maps, while the origins
        // visited are only those of one question, so they don't end the recursion.
        final FoundMaps outer = findingMaps.get(lookup);
        if (outer != null) {
            outer.asked = true;
            return outer.maps;
        }
        final FoundMaps found = new FoundMaps();
        findingMaps.put(lookup, found);
        try {
            while (true) {
                final List<Integer> maps = allocationsOf(lookups.get(lookup).map());
                // they only grow, as more maps give more objects
                if (!found.asked || maps.equals(found.maps)) {
                    return maps;
                }
                found.maps = maps;
            }
        } finally {
            findingMaps.remove(lookup);
        }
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

    /**
     * A field's value as read on a receiver.
     *
     * @param value the field's value over all objects
     * @param receiver the receiver
     * @param method the reading method
     * @param at the read, {@code method#index}, for counting
     * @param unknown what a read on objects of unknown origin gives
     * @return the value as read on those objects
     */
    AVal read(AVal value, AVal receiver, String method, String at, AVal unknown) {
        if (receiver.params() != 0 || !receiver.stored().isEmpty()) {
            return value;
        }
        if (!receiver.hasCreated()) {
            return receiver.mayBeThis() ? tag(value, List.of(AVal.RECEIVER)) : value;
        }
        if (receiver.mayBeThis()) {
            return value;
        }
        final Set<Ref> found = new HashSet<>();
        for (Ref o : receiver.objects()) {
            if (!objectsIn(((AVal.Created) o).site(), found, method)) {
                return value;
            }
        }
        if (found.isEmpty()) {
            unknownOriginRead(method, at);
            for (Ref o : receiver.objects()) {
                final Lookup l = o instanceof AVal.Created c ? lookups.get(c.site()) : null;
                if (l != null && l.key().anyConst()) {
                    return unknown.merge(AVal.unknown(List.of(), AVal.TOO_MANY_CONSTANTS));
                }
            }
            return unknown;
        }
        return tag(value, sorted(found));
    }

    /**
     * What an exact method returned, as seen by a call to it: parameters tagged with the callee's
     * receiver are tagged with the call's receiver objects instead, and those tagged with lookups
     * keyed by the callee's parameters with the objects stored under the call's arguments. Tags that
     * resolve to nothing drop the parameter, counted as a read of unknown origin; a receiver whose
     * objects aren't known leaves the parameter any object's.
     */
    AVal onCall(AVal returned, AVal receiver, AVal[] args, String callee, String method, String at) {
        if (returned.stored().stream().noneMatch(p -> p.objects().stream().anyMatch(o -> resolvedAt(o, callee)))) {
            return returned;
        }
        List<Ref> receiverObjects = null;
        if (receiver.mayBeThis() && !receiver.hasCreated() && receiver.params() == 0 && receiver.stored().isEmpty()) {
            receiverObjects = List.of(AVal.RECEIVER);
        } else if (!receiver.mayBeThis() && receiver.hasCreated() && receiver.params() == 0
                && receiver.stored().isEmpty()) {
            final Set<Ref> found = new HashSet<>();
            boolean known = true;
            for (Ref o : receiver.objects()) {
                known &= objectsIn(((AVal.Created) o).site(), found, method);
            }
            if (known) {
                receiverObjects = sorted(found);
            }
        }
        Set<AVal.Unknown> keyCauses = Set.of();
        boolean unknownReceiver = false;
        final Set<AVal.StoredParam> stored = new HashSet<>();
        for (AVal.StoredParam p : returned.stored()) {
            if (p.anyObject()) {
                stored.add(p);
                continue;
            }
            final Set<Ref> objects = new HashSet<>();
            boolean anyObject = false;
            boolean pendingReceiver = false;
            for (Ref o : p.objects()) {
                if (o instanceof AVal.Receiver) {
                    if (receiver == AVal.PENDING) {
                        // Must not be any object's here, even for now: values only grow, so it would
                        // stay once the receiver is made, e.g. by a method of another artifact, and
                        // this method is interpreted again (getterOfAnObjectMadeLater)
                        pendingReceiver = true;
                    } else if (receiverObjects == null) {
                        anyObject = true;
                    } else {
                        objects.addAll(receiverObjects);
                        unknownReceiver |= receiverObjects.isEmpty();
                    }
                } else if (resolvedAt(o, callee)) {
                    final Pending pending = o instanceof Row r ? new Pending(-1, r.table(), callee, r.params())
                            : pendings.get(((PendingKey) o).id());
                    final AVal key = new AVal(Set.of(), AVal.Completeness.EXACT, pending.params(), Set.of(), Set.of())
                            .inCaller(args);
                    final Set<Ref> rows = new HashSet<>();
                    lookupObjects(pending.lookup(), pending.table(), key, rows, new HashSet<>(), method);
                    if (rows.isEmpty()) {
                        // nothing is known to be in the map: said, or the value would be lost unsaid
                        keyCauses = AVal.causes(keyCauses, unknownKey(key));
                    }
                    objects.addAll(rows);
                } else {
                    objects.add(o);
                }
            }
            if (anyObject) {
                stored.add(p.ofAnyObject());
            } else if (objects.isEmpty()) {
                if (!pendingReceiver) {
                    unknownOriginRead(method, at);
                }
            } else {
                stored.add(new AVal.StoredParam(p.method(), p.index(), sorted(objects)));
            }
        }
        final Set<AVal.StoredParam> kept = AVal.union(Set.of(), stored);
        Set<AVal.Unknown> causes = returned.causes();
        if (kept.size() < stored.size()) {
            causes = AVal.causes(causes, Set.of(AVal.TOO_MANY_STORED));
        }
        if (!keyCauses.isEmpty()) {
            causes = AVal.causes(causes, keyCauses);
        }
        if (unknownReceiver) {
            // a field of an object nothing is known about, e.g. one a map returns: why it isn't known
            causes = AVal.causes(causes, receiver.causes());
        }
        return new AVal(returned.consts(),
                causes.isEmpty() ? returned.completeness() : returned.completeness().max(AVal.Completeness.OPEN),
                returned.params(), kept, returned.objects(), returned.selectors(), causes);
    }

    /** Why a lookup's key may be one that isn't known; none for constants and parameters only. */
    private static Set<AVal.Unknown> unknownKey(AVal key) {
        if (key.anyConst()) {
            return Set.of(AVal.TOO_MANY_CONSTANTS);
        }
        if (!key.causes().isEmpty()) {
            return key.causes();
        }
        return key.consts().isEmpty() && key.params() == 0 && !key.stored().isEmpty() ? Set.of(UNRESOLVED_KEY) : Set.of();
    }

    /** A lookup by a key passed in, which no call resolves here. */
    static final AVal.Unknown UNRESOLVED_KEY = AVal.Unknown.of(AVal.Cause.LOOKUP, "by a key passed in", null, -1);

    /**
     * What of a value may leave the analysis, for a reader in another artifact: a lookup keyed by
     * the method's parameters with what its map holds, so that the reader's calls choose the row.
     *
     * @param value what a method returns or a static field holds
     * @param method the method, or {@code null} for a field
     * @param objects the objects it is, {@link #leavingObjects}
     * @return the value
     */
    AVal.Passed leaving(AVal value, String method, Set<Ref> objects) {
        Set<AVal.StoredParam> stored = value.stored();
        Set<AVal.Unknown> causes = value.causes();
        if (stored.stream().anyMatch(p -> p.objects().stream().anyMatch(PendingKey.class::isInstance))) {
            final List<AVal.StoredParam> left = new ArrayList<>(stored.size());
            for (AVal.StoredParam p : stored) {
                final Set<Ref> readOn = new HashSet<>();
                for (Ref o : p.objects()) {
                    if (!(o instanceof PendingKey k)) {
                        readOn.add(o);
                        continue;
                    }
                    final Pending pending = pendings.get(k.id());
                    if (pending.method().equals(method)) {
                        readOn.add(new Row(pending.params(),
                                pending.table() != null ? pending.table() : tables.get(pending.lookup())));
                    } else {
                        // another method's parameters, e.g. of the one storing the field: no call of the reader's is its
                        causes = AVal.causes(causes, Set.of(UNRESOLVED_KEY));
                    }
                }
                if (!readOn.isEmpty()) {
                    left.add(new AVal.StoredParam(p.method(), p.index(), sorted(readOn)));
                }
            }
            stored = AVal.ordered(left);
        }
        return new AVal.Passed(value.consts(),
                causes.isEmpty() ? value.completeness() : value.completeness().max(AVal.Completeness.OPEN),
                value.params(), stored, value.selectors(), causes, objects);
    }

    /**
     * The objects created at sites a value may be, for a reader in another artifact.
     *
     * @param value what a method returns or a static field holds
     * @param method the method, or {@code null} for a field
     * @return the objects, see {@link AVal.Passed#objects}
     */
    Set<Ref> leavingObjects(AVal value, String method) {
        if (!value.hasCreated()) {
            return value.params() == 0 ? Set.of() : Set.of(AVal.ANY_OBJECT);
        }
        final Set<Ref> found = new HashSet<>();
        boolean known = value.params() == 0;
        for (Ref o : value.objects()) {
            known = known && o instanceof AVal.Created c && objectsIn(c.site(), found, method);
        }
        final Set<Ref> result = new HashSet<>();
        for (Ref o : found) {
            if (o instanceof Alloc) {
                result.add(o);
            } else if (o instanceof PendingKey k && pendings.get(k.id()).method().equals(method)) {
                final Pending pending = pendings.get(k.id());
                result.add(new Row(pending.params(), pending.table() != null ? pending.table() : tables.get(pending.lookup())));
            } else {
                known = false;
            }
        }
        return known ? result : Set.of(AVal.ANY_OBJECT);
    }

    /** Whether a call to a method resolves a tag: the receiver, or a key pending on its parameters. */
    private boolean resolvedAt(Ref o, String callee) {
        return o instanceof AVal.Receiver || o instanceof Row
                || (o instanceof PendingKey k && pendings.get(k.id()).method().equals(callee));
    }

    /**
     * A stored parameter as stored into a field: read on the receiver, it's no longer the storing
     * method's, so it's any object's.
     */
    static AVal.StoredParam detached(AVal.StoredParam p) {
        return p.objects().contains(AVal.RECEIVER) ? p.ofAnyObject() : p;
    }

    /**
     * Collects the objects an origin may be: itself for a {@code new}; for a map lookup, the
     * objects stored under its key; none for the result of another opaque call; for the result of
     * an exact method, the objects that method returns, its lookups keyed by the call's arguments.
     * A lookup keyed by a parameter of the method the objects are collected for adds a pending key.
     * An object an exact call returns from its own {@code new} keeps that call, whose arguments are
     * the method's parameters for it: one level of context, e.g. for a factory.
     *
     * @param found allocation sites, and pending keys
     * @param in the method whose parameters values are in terms of, after {@code toIn}
     * @param toIn turns a value of the method the origin is in into one of {@code in}
     * @return {@code false} if the origin's objects aren't known, e.g. an exact method returning
     *         what it was given
     * @param via the exact call returning the origin, -1 for none yet, -2 for no context
     */
    private boolean objects(int origin, Set<Ref> found, Set<Integer> visited, String in, UnaryOperator<AVal> toIn,
            int via) {
        return objects(origin, found, visited, in, toIn, via, null);
    }

    /**
     * Collects the objects an origin in a method's value may be. One in another method came by way of
     * a field: what it's looked up by are that method's parameters, which no call to this one gives.
     */
    private boolean objectsIn(int origin, Set<Ref> found, String method) {
        final String in = method != null && method.equals(methodOf.apply(origin)) ? method : null;
        return objects(origin, found, new HashSet<>(), in, v -> v, -1);
    }

    /**
     * Collects the objects an origin may be, optionally also collecting known allocated class names
     * returned by calls into other artifacts.
     *
     * @param origin the origin's site id
     * @param found allocation sites, and pending keys
     * @param visited origins already visited
     * @param in the method whose parameters values are in terms of, after {@code toIn}
     * @param toIn turns a value of the method the origin is in into one of {@code in}
     * @param via the exact call returning the origin, -1 for none yet, -2 for no context
     * @param externalTypes if non-null, receives known class names returned by external calls
     * @return {@code false} if the origin's objects aren't known
     */
    private boolean objects(int origin, Set<Ref> found, Set<Integer> visited, String in, UnaryOperator<AVal> toIn,
            int via, Set<String> externalTypes) {
        if (!visited.add(origin)) {
            return true;
        }
        tracker.read(ORIGIN, origin);
        if (allocations.contains(origin)) {
            found.add(new Alloc(origin, via >= 0 ? via : -1));
            return true;
        }
        if (!own.test(origin)) {
            found.add(new Alloc(origin, via >= 0 ? via : -1));
            return true;
        }
        final AVal receiver = receiverResults.get(origin);
        if (receiver != null) {
            if (receiver.params() != 0 || !receiver.stored().isEmpty()) {
                return false;
            }
            for (Ref o : receiver.objects()) {
                if (o == AVal.RECEIVER) {
                    found.add(AVal.RECEIVER);
                } else if (!objects(((AVal.Created) o).site(), found, visited, in, toIn, via, externalTypes)) {
                    return false;
                }
            }
            return true;
        }
        final Lookup lookup = lookups.get(origin);
        if (lookup != null) {
            lookupObjects(origin, null, toIn.apply(lookup.key()), found, visited, in);
            return true;
        }
        final Set<Ref> external = externalTypes == null ? externalObjects.get(origin) : null;
        if (external != null) {
            for (Ref o : external) {
                if (o instanceof Alloc a) {
                    found.add(new Alloc(a.site(), via == -1 ? origin : -1, a.row()));
                } else if (o instanceof Row r) {
                    final AVal key = new AVal(Set.of(), AVal.Completeness.EXACT, r.params(), Set.of(), Set.of())
                            .inCaller(exactCallArgs.get(origin));
                    lookupObjects(-1, r.table(), toIn.apply(key), found, visited, in);
                } else {
                    return false;
                }
            }
            return true;
        }
        final Set<String> extTypes = externalResultTypes.get(origin);
        if (extTypes != null) {
            if (externalTypes != null) {
                externalTypes.addAll(extTypes);
            }
            return true;
        }
        if (opaqueResults.contains(origin)) {
            // Must be here, after the classes another artifact's summary names: when classes are
            // asked for, a call whose objects' classes nothing names leaves them unknown. Its value
            // can carry no cause but an object made there ("new lib/Md", which onlyAllocations
            // lets through), so this is the one place that sees those classes aren't known.
            return externalTypes == null;
        }
        final String callee = exactResults.get(origin);
        if (callee == null) {
            return false;
        }
        final AVal r = returns == null ? null : returns.apply(callee);
        // returns what it's given: those objects aren't followed, its own are
        boolean known = r == null || r.params() == 0;
        final AVal[] args = exactCallArgs.get(origin);
        final UnaryOperator<AVal> inCaller = args == null ? toIn : v -> toIn.apply(v.inCaller(args));
        // none yet in this round: later rounds add them
        tracker.read(OBJECTS, callee);
        for (int o : new ArrayList<>(returnedObjects.getOrDefault(callee, Set.of()))) {
            final boolean here = callee.equals(methodOf.apply(o)); // or read from a field, see objectsIn
            known &= objects(o, found, visited, here ? in : null, here ? inCaller : v -> v, via == -1 ? origin : -2,
                    externalTypes);
        }
        return known;
    }

    /**
     * Collects the objects a lookup may return for a key: those stored under its constants, and
     * under keys that aren't known; a pending key for its parameters; for a key that isn't known,
     * all the map holds, each marked as one of them ({@link Alloc#row}).
     *
     * @param lookup the lookup, -1 for one in another artifact
     * @param table what the map of a lookup in another artifact holds, else {@code null}
     */
    private void lookupObjects(int lookup, Table table, AVal key, Set<Ref> found, Set<Integer> visited, String in) {
        if (key.params() != 0 && in != null) {
            if (table == null) {
                // Must be here, read by the interpretation making the key pending: it's interpreted, and what
                // it returns published, again when the map grows, and readers elsewhere get the rows from it.
                tables.put(lookup, tableOf(lookup));
            }
            found.add(new PendingKey(pendingIds.computeIfAbsent(new Pending(lookup, table, in, key.params()), k -> {
                final int id = FIRST_PENDING - pendings.size();
                pendings.put(id, k);
                return id;
            })));
        }
        if (openKey(key, in)) {
            if (table != null) {
                found.addAll(rows(table));
                return;
            }
            final Set<Ref> all = new HashSet<>();
            for (int map : mapsOf(lookup)) {
                final List<AVal> values = new ArrayList<>(entries(map).values());
                final AVal any = mapAnyKey.get(map); // read with its entries, above
                if (any != null) {
                    values.add(any);
                }
                for (AVal v : values) {
                    for (Ref o : v.objects()) {
                        // with the origins visited so far: a map may hold what a lookup in it returned
                        objects(((AVal.Created) o).site(), all, visited, null, x -> x, -2);
                    }
                }
            }
            addRows(all, found);
            return;
        }
        if (key.consts().isEmpty()) {
            return; // no value yet, or the pending key only
        }
        if (table != null) {
            for (Object k : key.consts()) {
                found.addAll(table.rows().getOrDefault(k, List.of()));
            }
            found.addAll(table.anyKey());
            return;
        }
        for (int map : mapsOf(lookup)) {
            final List<AVal> values = new ArrayList<>();
            for (Object k : key.consts()) {
                final AVal v = entries(map).get(k);
                if (v != null) {
                    values.add(v);
                }
            }
            final AVal any = mapAnyKey.get(map); // read with its entries, above
            if (any != null) {
                values.add(any);
            }
            for (AVal v : values) {
                for (Ref o : v.objects()) {
                    objects(((AVal.Created) o).site(), found, visited, null, x -> x, -2);
                }
            }
        }
    }

    /**
     * Whether a key may be one that isn't known, e.g. read from a document. One without anything
     * has no value yet: later rounds give it one.
     */
    private static boolean openKey(AVal key, String in) {
        return key.anyConst() || key.completeness() != AVal.Completeness.EXACT || !key.stored().isEmpty()
                || !key.objects().isEmpty() || (key.params() != 0 && in == null);
    }

    /** All the objects a map holds, as rows. */
    private static Set<Ref> rows(Table table) {
        final Set<Ref> result = new HashSet<>();
        for (List<Ref> row : table.rows().values()) {
            addRows(row, result);
        }
        addRows(table.anyKey(), result);
        return result;
    }

    private static void addRows(Collection<Ref> objects, Set<Ref> rows) {
        for (Ref o : objects) {
            rows.add(o instanceof Alloc a ? a.asRow() : o);
        }
    }

    /**
     * What a lookup by a method's parameters may return where no call to the method says what they
     * are.
     *
     * @param key the pending key
     * @return all the objects its map holds, ascending
     */
    List<Ref> rows(PendingKey key) {
        final Pending pending = pendings.get(key.id());
        final Table table = pending.table() != null ? pending.table() : tables.get(pending.lookup());
        return table == null ? List.of() : sorted(rows(table));
    }

    /** All a lookup's map holds, by key. */
    private Table tableOf(int lookup) {
        final Map<Object, Set<Ref>> rows = new HashMap<>();
        final Set<Ref> anyKey = new HashSet<>();
        for (int map : mapsOf(lookup)) {
            entries(map).forEach((k, v) -> created(v, rows.computeIfAbsent(k, x -> new HashSet<>())));
            final AVal any = mapAnyKey.get(map); // read with its entries, above
            if (any != null) {
                created(any, anyKey);
            }
        }
        final Map<Object, List<Ref>> sorted = new HashMap<>(rows.size() * 2);
        rows.forEach((k, v) -> sorted.put(k, sorted(v)));
        return new Table(sorted, sorted(anyKey));
    }

    /** Collects the objects created at sites a value stored in a map may be. */
    private void created(AVal stored, Set<Ref> found) {
        for (Ref o : stored.objects()) {
            objects(((AVal.Created) o).site(), found, new HashSet<>(), null, x -> x, -2);
        }
    }

    /** A field's value with its untagged stored parameters tagged with objects. */
    private static AVal tag(AVal value, List<Ref> objects) {
        final Set<AVal.StoredParam> tagged = new HashSet<>();
        for (AVal.StoredParam p : value.stored()) {
            tagged.add(p.anyObject() ? new AVal.StoredParam(p.method(), p.index(), objects) : p);
        }
        return new AVal(value.consts(), value.completeness(), 0, AVal.union(Set.of(), tagged), value.objects(), 0,
                value.causes());
    }

    private static List<Ref> sorted(Collection<Ref> refs) {
        return AVal.sorted(refs);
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
