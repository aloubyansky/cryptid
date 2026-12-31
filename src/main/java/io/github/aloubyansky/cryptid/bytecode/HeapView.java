package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.UnaryOperator;

import io.github.aloubyansky.cryptid.bytecode.AVal.Alloc;
import io.github.aloubyansky.cryptid.bytecode.AVal.PendingKey;
import io.github.aloubyansky.cryptid.bytecode.AVal.Ref;
import io.github.aloubyansky.cryptid.bytecode.AVal.Row;
import io.github.aloubyansky.cryptid.bytecode.AVal.Table;

/**
 * The objects of an analysis as a method being interpreted sees them: where its own calls and
 * {@code new}s are asked about, what the interpretation found so far comes first, then what's
 * published of all methods, read through {@link Reads}. It answers what a field read on a receiver gives (see {@code
 * docs/heap-abstraction.md}):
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
 */
final class HeapView {

    /** The maps of a lookup, as far as found, and whether finding them needed them. */
    private static final class FoundMaps {
        List<Integer> maps = List.of();
        boolean asked;
    }

    private final Reads reads;
    /** Site -> what the interpretation found of it so far: added to while it runs. */
    private final Map<Integer, Origin> own;
    /** The objects the method is called with, or {@code null}. */
    private final GivenObjects given;
    /** The maps found so far of the lookups {@link #mapsOf} is finding them for, one within another. */
    private final Map<Integer, FoundMaps> findingMaps = new HashMap<>();
    /** The instructions reading a field of objects of unknown origin, or {@code null} if that's not counted. */
    private final Set<Integer> unknownOriginReads;
    /**
     * Whether following objects met some whose creating sites aren't known, besides those found: what's
     * read of them all is then open. Whoever follows objects clears it before.
     */
    private boolean siteless;

    /**
     * Creates the view of a method being interpreted.
     *
     * @param reads what's known so far
     * @param own what comes before that, by site
     */
    HeapView(Reads reads, Map<Integer, Origin> own) {
        this(reads, own, null);
    }

    /** As {@link #HeapView(Reads, Map)}, the method being called with some objects, or {@code null}. */
    HeapView(Reads reads, Map<Integer, Origin> own, GivenObjects given) {
        this(reads, own, given, new HashSet<>());
    }

    /** Creates the view of whoever asks about the objects from outside any method: what's published. */
    HeapView(Reads reads) {
        this(reads, Map.of(), null, null);
    }

    private HeapView(Reads reads, Map<Integer, Origin> own, GivenObjects given, Set<Integer> unknownOriginReads) {
        this.reads = reads;
        this.own = own;
        this.given = given;
        this.unknownOriginReads = unknownOriginReads;
    }

    /** How many of the method's instructions read a field of objects of unknown origin. */
    int unknownOriginReads() {
        return unknownOriginReads.size();
    }

    private void unknownOriginRead(int at) {
        if (unknownOriginReads != null) {
            unknownOriginReads.add(at);
        }
    }

    /** What's known of a site, or {@code null}: the method's own first. */
    Origin origin(int site) {
        final Origin o = own.get(site);
        return o != null ? o : reads.origin(site);
    }

    private boolean isArray(int site) {
        return origin(site) instanceof Origin.New n && n.isArray();
    }

    /**
     * The arrays a value may be, as far as followed: those that leave a method with it.
     *
     * @param value the value
     * @return their allocation sites
     */
    Set<Integer> arraysOf(AVal value) {
        if (!value.hasCreated()) {
            return Set.of();
        }
        Set<Integer> arrays = Set.of();
        for (int a : allocationsOf(value)) {
            if (isArray(a)) {
                if (arrays.isEmpty()) {
                    arrays = new HashSet<>();
                }
                arrays.add(a);
            }
        }
        return arrays;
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
            v = v.merge(reads.elements(a));
            open |= method.equals(reads.methodOf(a)) ? left.contains(a) : reads.leaked(a);
        }
        return open ? v.merge(AVal.unknown(List.of(array), cause)) : v;
    }

    /** The arrays created at known sites a value may be, whatever else it may be. */
    Set<Integer> arraysIn(AVal value) {
        final Set<Integer> sites = new HashSet<>();
        arraySites(value, sites);
        return sites;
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
                if (f instanceof Alloc a && isArray(a.site())) {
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
     * sites, as far as followed, and the method's receiver or parameters only if it's interpreted for
     * their classes.
     *
     * @param receiver the receiver
     * @return the allocated classes, or {@code null} if any of its objects isn't known
     */
    Set<String> allocatedTypes(AVal receiver) {
        if (given != null && (receiver.mayBeThis() || receiver.params() != 0)) {
            return givenTypes(receiver);
        }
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
            final String t = o instanceof Alloc a && origin(a.site()) instanceof Origin.New n ? n.type() : null;
            if (t == null) {
                return null;
            }
            types.add(t);
        }
        return types.isEmpty() ? null : types;
    }

    /**
     * The objects a value may be, by class: what a call given it passes on.
     *
     * @param value the value
     * @return as {@link GivenObjects} has it, {@code null} if not all classes are known
     */
    Map<String, Set<Integer>> objectsOf(AVal value) {
        final Set<String> types = allocatedTypes(value);
        if (types == null) {
            return null;
        }
        final List<Integer> sites = sitesOf(value, null);
        final Map<String, Set<Integer>> result = new TreeMap<>();
        if (sites != null) {
            for (int s : sites) {
                // of one given, the class is known by who gives it
                final String type = origin(s) instanceof Origin.New n ? n.type() : givenType(s);
                if (type == null) {
                    result.clear();
                    break;
                }
                result.computeIfAbsent(type, k -> new HashSet<>()).add(s);
            }
        }
        for (String t : types) {
            result.putIfAbsent(t, GivenObjects.ANY);
        }
        return result;
    }

    /** The class of an object the method is given, or {@code null}. */
    private String givenType(int site) {
        if (given != null) {
            final String type = typeIn(given.self(), site);
            if (type != null) {
                return type;
            }
            for (Map<String, Set<Integer>> p : given.params()) {
                final String t = typeIn(p, site);
                if (t != null) {
                    return t;
                }
            }
        }
        return null;
    }

    private static String typeIn(Map<String, Set<Integer>> objects, int site) {
        if (objects != null) {
            for (Map.Entry<String, Set<Integer>> e : objects.entrySet()) {
                if (e.getValue().contains(site)) {
                    return e.getKey();
                }
            }
        }
        return null;
    }

    /**
     * The sites creating the objects a value may be, if these are all it may be: what others hold is
     * left out then. {@code this} and parameters count as the objects the method is given.
     *
     * @param value the value
     * @param method the method it's in, or {@code null}
     * @return the sites, at least one, or {@code null} if it may be another object
     */
    private List<Integer> sitesOf(AVal value, String method) {
        // Must ask for the causes, too: an object from a parameter's array, a list or a field that isn't
        // known is only a cause beside those created here, and may hold what's left out
        if (!value.consts().isEmpty() || !value.stored().isEmpty() || !madeOnly(value, true)) {
            return null;
        }
        final Set<Integer> sites = new HashSet<>();
        if (value.mayBeThis() && (given == null || !addSites(given.self(), sites))) {
            return null;
        }
        for (int p = 0; p < AVal.MAX_PARAMS && value.params() >>> p != 0; p++) {
            if ((value.params() & 1L << p) != 0 && (given == null || !addSites(given.param(p), sites))) {
                return null;
            }
        }
        final Set<Ref> found = new HashSet<>();
        final boolean outer = siteless;
        siteless = false;
        try {
            for (Ref o : value.objects()) {
                if (o == AVal.RECEIVER) {
                    continue;
                }
                if (!(o instanceof AVal.Created c) || !objectsIn(c.site(), found, method) || siteless) {
                    return null;
                }
            }
        } finally {
            siteless = outer;
        }
        for (Ref o : found) {
            if (o == AVal.RECEIVER && given != null && addSites(given.self(), sites)) {
                continue;
            }
            if (!(o instanceof Alloc a)) {
                return null;
            }
            sites.add(a.site());
        }
        return sites.isEmpty() ? null : new ArrayList<>(sites);
    }

    private static List<Ref> allocated(List<Integer> sites) {
        final Set<Ref> refs = new HashSet<>();
        for (int s : sites) {
            refs.add(new Alloc(s, -1));
        }
        return sorted(refs);
    }

    private static boolean addSites(Map<String, Set<Integer>> objects, Set<Integer> to) {
        if (objects == null) {
            return false;
        }
        for (Set<Integer> sites : objects.values()) {
            if (sites.isEmpty()) {
                return false;
            }
            to.addAll(sites);
        }
        return !objects.isEmpty();
    }

    /** The classes of a value that may be the method's receiver or a parameter, or {@code null} if any isn't known. */
    private Set<String> givenTypes(AVal value) {
        final Set<String> types = new HashSet<>();
        if (value.mayBeThis()) {
            if (given.self() == null) {
                return null;
            }
            types.addAll(given.self().keySet());
        }
        for (int p = 0; p < AVal.MAX_PARAMS && value.params() >>> p != 0; p++) {
            if ((value.params() & 1L << p) != 0) {
                if (given.param(p) == null) {
                    return null;
                }
                types.addAll(given.param(p).keySet());
            }
        }
        final Set<Ref> others = new HashSet<>(value.objects());
        others.remove(AVal.RECEIVER);
        final AVal rest = new AVal(value.consts(), value.completeness(), 0, value.stored(),
                OrderedSet.copyOf(others, AVal.REF_ORDER), 0,
                value.causes());
        if (others.isEmpty()) {
            return onlyAllocations(rest) ? types : null;
        }
        final Set<String> created = allocatedTypes(rest);
        if (created == null) {
            return null;
        }
        types.addAll(created);
        return types;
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
        return madeOnly(v);
    }

    /** Whether nothing makes a value unknown but objects created by {@code new}, or the receiver. */
    private static boolean madeOnly(AVal v) {
        return madeOnly(v, false);
    }

    /** As {@link #madeOnly(AVal)}, or {@code null}, which holds nothing. */
    private static boolean madeOnly(AVal v, boolean orNull) {
        for (AVal.Unknown u : v.causes()) {
            if (!(u.kind() == AVal.Cause.OBJECT && isMade(u) || orNull && u.isNull())) {
                return false;
            }
        }
        return true;
    }

    private static boolean isMade(AVal.Unknown u) {
        return u.detail() != null && (u.detail().startsWith("new ") || u.detail().equals("this"));
    }

    /**
     * The allocated classes of the objects an exact method returns, when every returned object has
     * a known allocated class; empty otherwise.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @return the internal class names, sorted, or empty if unknown
     */
    Set<String> returnedTypes(String method) {
        final Set<Integer> objs = reads.returnedObjects(method);
        if (objs.isEmpty()) {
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
            final String t = o instanceof Alloc a && origin(a.site()) instanceof Origin.New n ? n.type() : null;
            if (t == null) {
                return Set.of();
            }
            types.add(t);
        }
        return types.isEmpty() ? Set.of() : OrderedSet.copyOf(types, Comparator.naturalOrder());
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
                final AVal map = ((Origin.Call) origin(lookup)).lookup().map();
                siteless |= map.mayBeThis() || map.params() != 0 || !map.stored().isEmpty() || mayBeOther(map);
                final List<Integer> maps = allocationsOf(map);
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
     * A field's value as read on a receiver.
     *
     * @param stored the field's value over all objects, or {@code null} if nothing is stored into it
     * @param field the field, {@code owner.name}
     * @param apart whether what only others than the receiver hold is left out, where that's known
     * @param receiver the receiver
     * @param method the reading method
     * @param at the reading instruction's index, for counting
     * @param unknown what a read on objects of unknown origin gives
     * @return the value as read on those objects
     */
    AVal read(AVal stored, String field, boolean apart, AVal receiver, String method, int at, AVal unknown) {
        final AVal value = stored == null ? unknown : stored;
        apart &= stored != null && stored != AVal.PENDING;
        if (apart && given != null && (receiver.params() != 0 || receiver.mayBeThis())) {
            final List<Integer> sites = sitesOf(receiver, method);
            if (sites != null) {
                final AVal held = reads.held(method, field, sites, value);
                final AVal theirs = held == AVal.NONE ? unknown : held;
                // what's stored from a parameter is followed up from the receiver, where it's this alone
                return tag(theirs, receiver.params() == 0 && !receiver.hasCreated() ? List.of(AVal.RECEIVER)
                        : allocated(sites));
            }
        }
        if (receiver.params() != 0 || !receiver.stored().isEmpty()) {
            return value;
        }
        if (!receiver.hasCreated()) {
            if (!receiver.mayBeThis()) {
                return value;
            }
            final AVal ofThis = tag(value, List.of(AVal.RECEIVER));
            return apart ? ofThis.readFrom(field, unknown) : ofThis;
        }
        if (receiver.mayBeThis()) {
            return value;
        }
        final Set<Ref> found = new HashSet<>();
        siteless = mayBeOther(receiver);
        for (Ref o : receiver.objects()) {
            if (!objectsIn(((AVal.Created) o).site(), found, method)) {
                return value;
            }
        }
        final boolean other = siteless;
        if (found.isEmpty()) {
            unknownOriginRead(at);
            for (Ref o : receiver.objects()) {
                if (o instanceof AVal.Created c && origin(c.site()) instanceof Origin.Call l && l.lookup() != null
                        && l.lookup().key().anyConst()) {
                    return unknown.merge(AVal.unknown(List.of(), AVal.TOO_MANY_CONSTANTS));
                }
            }
            return unknown;
        }
        AVal held = value;
        final List<Integer> sites = apart ? sitesOf(receiver, method) : null;
        if (sites != null) {
            held = reads.held(method, field, sites, value);
            if (held == AVal.PENDING) {
                return held;
            }
            if (held == AVal.NONE) {
                // null, or 0
                held = unknown;
            }
        }
        final AVal ofFound = tag(held, sorted(found));
        // Must say so here: what's given to other objects is left out, and the receiver's own causes, why
        // it may be another, stay behind with it. Constants are those of any object, so none is left out
        return other && !held.stored().isEmpty() ? ofFound.merge(unknown) : ofFound;
    }

    /**
     * Whether a value may be an object besides those it names, which are to be followed: something
     * lost, but not in a lookup, which is followed to what its map holds, nor {@code null}.
     */
    private static boolean mayBeOther(AVal value) {
        return !otherCauses(value.causes()).isEmpty();
    }

    /** The causes saying that a value may be an object besides those it names. */
    private static Set<AVal.Unknown> otherCauses(Set<AVal.Unknown> causes) {
        Set<AVal.Unknown> other = Set.of();
        for (AVal.Unknown u : causes) {
            if (isOther(u)) {
                other = AVal.causes(other, Set.of(u));
            }
        }
        return other;
    }

    private static boolean isOther(AVal.Unknown u) {
        if (u.kind() == AVal.Cause.OBJECT) {
            return !isMade(u);
        }
        if (u.kind() == AVal.Cause.LOOKUP || u.isNull()) {
            return false;
        }
        if (u.via() == null) {
            return true;
        }
        for (AVal.Unknown v : u.via()) {
            if (isOther(v)) {
                return true;
            }
        }
        return false;
    }

    /**
     * What an exact method returned, as seen by a call to it: parameters tagged with the callee's
     * receiver are tagged with the call's receiver objects instead, and those tagged with lookups
     * keyed by the callee's parameters with the objects stored under the call's arguments. Tags that
     * resolve to nothing drop the parameter, counted as a read of unknown origin; a receiver whose
     * objects aren't known leaves the parameter any object's.
     */
    AVal onCall(AVal returned, AVal receiver, AVal[] args, String callee, String method, int at) {
        if (returned.split() == null) {
            return ofAnyOnCall(returned, receiver, args, callee, method, at);
        }
        if (receiver == AVal.PENDING) {
            // Must wait: values only grow, so what any object holds would stay once the receiver is made
            return AVal.PENDING;
        }
        final AVal any = returned.withSplit(null);
        final List<Integer> sites = sitesOf(receiver, method);
        if (sites == null && receiver.mayBeThis() && receiver.params() == 0 && receiver.stored().isEmpty()
                && !receiver.hasCreated()) {
            // the caller's own receiver: its callers know
            return ofAnyOnCall(any, receiver, args, callee, method, at)
                    .withSplit(returned.splitWith(v -> ofAnyOnCall(v, receiver, args, callee, method, at)));
        }
        if (sites == null) {
            return ofAnyOnCall(any, receiver, args, callee, method, at);
        }
        AVal theirs = returned.split().rest();
        for (Map.Entry<String, AVal.OfThis> e : returned.split().fields().entrySet()) {
            final AVal held = reads.held(method, e.getKey(), sites, e.getValue().value());
            if (held == AVal.PENDING) {
                return AVal.PENDING;
            }
            theirs = theirs.merge(held == AVal.NONE ? e.getValue().unknown() : held);
        }
        return ofAnyOnCall(new AVal(theirs.consts(), theirs.completeness(), theirs.params(), theirs.stored(),
                returned.objects(), theirs.selectors(), theirs.causes()), receiver, args, callee, method, at);
    }

    /** As {@link #onCall}, where fields hold what any object's do, but for parameters stored into them. */
    private AVal ofAnyOnCall(AVal returned, AVal receiver, AVal[] args, String callee, String method, int at) {
        if (returned.stored().stream().noneMatch(p -> p.objects().stream().anyMatch(o -> resolvedAt(o, callee)))) {
            return returned;
        }
        List<Ref> receiverObjects = null;
        boolean otherReceiver = false;
        if (receiver.mayBeThis() && !receiver.hasCreated() && receiver.params() == 0 && receiver.stored().isEmpty()) {
            receiverObjects = List.of(AVal.RECEIVER);
        } else if (!receiver.mayBeThis() && receiver.hasCreated() && receiver.params() == 0
                && receiver.stored().isEmpty()) {
            final Set<Ref> found = new HashSet<>();
            boolean known = true;
            siteless = mayBeOther(receiver);
            for (Ref o : receiver.objects()) {
                known &= objectsIn(((AVal.Created) o).site(), found, method);
            }
            if (known) {
                receiverObjects = sorted(found);
                otherReceiver = siteless;
            }
        } else if (given != null && receiver.params() != 0) {
            final List<Integer> sites = sitesOf(receiver, method);
            receiverObjects = sites == null ? null : allocated(sites);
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
                        unknownReceiver |= receiverObjects.isEmpty() || otherReceiver;
                    }
                } else if (resolvedAt(o, callee)) {
                    final Heap.Pending pending = o instanceof Row r ? new Heap.Pending(-1, r.table(), callee, r.params())
                            : reads.pending((PendingKey) o);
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
                    unknownOriginRead(at);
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
            final Set<AVal.Unknown> other = otherCauses(receiver.causes());
            causes = AVal.causes(causes, other.isEmpty() ? receiver.causes() : other);
        }
        return new AVal(returned.consts(),
                causes.isEmpty() ? returned.completeness() : returned.completeness().max(AVal.Completeness.OPEN),
                returned.params(), kept, returned.objects(), returned.selectors(), causes);
    }

    /**
     * Collects the objects a value may be, as far as followed.
     *
     * @param value the value, besides its parameters
     * @param method the method whose value it is
     * @param sites the sites creating them, added to
     * @param receiver what to add for the method's receiver
     * @return whether it's one of them, not another
     */
    boolean sitesOf(AVal value, String method, Set<Integer> sites, int receiver) {
        // a cause besides an object made: also what a call, a field or a lookup gives
        boolean all = value.stored().isEmpty() && madeOnly(value);
        for (Ref o : value.objects()) {
            if (o == AVal.RECEIVER) {
                sites.add(receiver);
                continue;
            }
            if (!(o instanceof AVal.Created c)) {
                all = false;
                continue;
            }
            final Set<Ref> found = new HashSet<>();
            siteless = false;
            all &= objectsIn(c.site(), found, method) && !found.isEmpty() && !siteless;
            for (Ref f : found) {
                if (f instanceof Alloc a) {
                    sites.add(a.site());
                } else if (f == AVal.RECEIVER) {
                    sites.add(receiver);
                } else {
                    all = false;
                }
            }
        }
        return all;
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
                    final Heap.Pending pending = reads.pending(k);
                    if (pending.method().equals(method)) {
                        readOn.add(new Row(pending.params(),
                                tableOf(pending)));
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
                value.params(), stored, value.selectors(), causes, objects,
                // a lookup's key means nothing in another artifact
                stored == value.stored() ? value.split() : null);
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
            } else if (o instanceof PendingKey k && reads.pending(k).method().equals(method)) {
                final Heap.Pending pending = reads.pending(k);
                result.add(new Row(pending.params(), tableOf(pending)));
            } else {
                known = false;
            }
        }
        return known ? result : Set.of(AVal.ANY_OBJECT);
    }

    /** Whether a call to a method resolves a tag: the receiver, or a key pending on its parameters. */
    private boolean resolvedAt(Ref o, String callee) {
        return o instanceof AVal.Receiver || o instanceof Row
                || (o instanceof PendingKey k && reads.pending(k).method().equals(callee));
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
        final String in = method != null && method.equals(reads.methodOf(origin)) ? method : null;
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
        final Origin from = origin(origin);
        if (from instanceof Origin.New || !reads.owns(origin)) {
            // never changes, so not noted as read
            found.add(new Alloc(origin, via >= 0 ? via : -1));
            return true;
        }
        // Must be noted for the method's own calls, too: one read before the rest of the method adds
        // to it is read again only as the method is interpreted again, once it's published
        reads.originRead(origin);
        if (!(from instanceof Origin.Call call)) {
            return false;
        }
        final AVal receiver = call.receiver();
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
        if (call.lookup() != null) {
            lookupObjects(origin, null, toIn.apply(call.lookup().key()), found, visited, in);
            return true;
        }
        final Set<Ref> external = externalTypes == null ? call.externalObjects() : null;
        if (external != null) {
            for (Ref o : external) {
                if (o instanceof Alloc a) {
                    found.add(new Alloc(a.site(), via == -1 ? origin : -1, a.row()));
                } else if (o instanceof Row r) {
                    final AVal key = new AVal(Set.of(), AVal.Completeness.EXACT, r.params(), Set.of(), Set.of())
                            .inCaller(call.args());
                    lookupObjects(-1, r.table(), toIn.apply(key), found, visited, in);
                } else {
                    return false;
                }
            }
            return true;
        }
        final Set<String> extTypes = call.externalTypes();
        if (extTypes != null) {
            if (externalTypes != null) {
                externalTypes.addAll(extTypes);
            } else {
                siteless = true;
            }
            return true;
        }
        if (call.opaque()) {
            // Must be here, after the classes another artifact's summary names: when classes are
            // asked for, a call whose objects' classes nothing names leaves them unknown. Its value
            // can carry no cause but an object made there ("new lib/Md", which onlyAllocations
            // lets through), so this is the one place that sees those classes aren't known.
            siteless = true;
            return externalTypes == null;
        }
        final String callee = call.callee();
        if (callee == null) {
            return false;
        }
        final AVal r = reads.returned(callee);
        // returns what it's given: those objects aren't followed, its own are
        boolean known = r == null || r.params() == 0;
        final AVal[] args = call.args();
        final UnaryOperator<AVal> inCaller = args == null ? toIn : v -> toIn.apply(v.inCaller(args));
        // none yet in this round: later rounds add them
        for (int o : new ArrayList<>(reads.returnedObjects(callee))) {
            final boolean here = callee.equals(reads.methodOf(o)); // or read from a field, see objectsIn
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
                // Must be read here, though not used, by the interpretation making the key pending: it's interpreted,
                // and what it returns published, again when the map grows, and readers elsewhere get the rows from it.
                tableOf(lookup);
            }
            found.add(reads.pendingKey(new Heap.Pending(lookup, table, in, key.params())));
        }
        if (openKey(key, in)) {
            if (table != null) {
                found.addAll(rows(table));
                return;
            }
            final Set<Ref> all = new HashSet<>();
            for (int map : mapsOf(lookup)) {
                final List<AVal> values = new ArrayList<>(reads.entries(map).values());
                final AVal any = reads.anyKey(map); // read with its entries, above
                if (any != null) {
                    values.add(any);
                }
                for (AVal v : values) {
                    siteless |= mayBeOther(v);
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
                final AVal v = reads.entries(map).get(k);
                if (v != null) {
                    values.add(v);
                }
            }
            final AVal any = reads.anyKey(map); // read with its entries, above
            if (any != null) {
                values.add(any);
            }
            for (AVal v : values) {
                siteless |= mayBeOther(v);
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
        final Heap.Pending pending = reads.pending(key);
        return sorted(rows(tableOf(pending)));
    }

    /** What the map of a pending lookup holds. */
    private Table tableOf(Heap.Pending pending) {
        return pending.table() != null ? pending.table() : tableOf(pending.lookup());
    }

    /** All a lookup's map holds, by key. */
    private Table tableOf(int lookup) {
        final Map<Object, Set<Ref>> rows = new HashMap<>();
        final Set<Ref> anyKey = new HashSet<>();
        for (int map : mapsOf(lookup)) {
            reads.entries(map).forEach((k, v) -> created(v, rows.computeIfAbsent(k, x -> new HashSet<>())));
            final AVal any = reads.anyKey(map); // read with its entries, above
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
}
