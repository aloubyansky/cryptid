package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.Collection;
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
    private final MethodInput given;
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
     * @param given what the method is given, {@link MethodInput#NONE} for all callers
     */
    HeapView(Reads reads, Map<Integer, Origin> own, MethodInput given) {
        this(reads, own, given, new HashSet<>());
    }

    /** Creates the view of whoever asks about the objects from outside any method: what's published. */
    HeapView(Reads reads) {
        this(reads, Map.of(), MethodInput.NONE, null);
    }

    private HeapView(Reads reads, Map<Integer, Origin> own, MethodInput given, Set<Integer> unknownOriginReads) {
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
            v = v.merge(reads.elements(a), reads.limits());
            open |= method.equals(reads.methodOf(a)) ? left.contains(a) : reads.leaked(a);
        }
        return open ? v.merge(AVal.unknown(List.of(array), cause), reads.limits()) : v;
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
        if (receiver.mayBeThis() || receiver.params() != 0) {
            return givenTypes(receiver);
        }
        if (receiver.mayBeThis() || !receiver.hasCreated() || !onlyAllocations(receiver)) {
            return null;
        }
        final Set<Ref> found = new HashSet<>();
        final Set<String> types = new HashSet<>();
        for (Ref o : receiver.objects()) {
            if (!objects(((AVal.Created) o).site(), found, new HashSet<>(), null, v -> v, -1, true)) {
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
     * @return as {@link MethodInput} has it, {@code null} if not all classes are known, each object however it was
     *         returned and looked up
     */
    Map<String, Set<Alloc>> objectsOf(AVal value) {
        final Set<String> types = allocatedTypes(value);
        if (types == null) {
            return null;
        }
        final List<Integer> sites = sitesOf(value, null);
        final Map<String, Set<Alloc>> result = new TreeMap<>();
        if (sites != null) {
            for (int s : sites) {
                // of one given, the class is known by who gives it
                final String type = origin(s) instanceof Origin.New n ? n.type() : givenType(s);
                if (type == null) {
                    result.clear();
                    break;
                }
                result.computeIfAbsent(type, k -> new HashSet<>()).add(new Alloc(s, -1));
            }
        }
        for (String t : types) {
            result.putIfAbsent(t, MethodInput.ANY);
        }
        return result;
    }

    /**
     * The objects a value may be, by class, each with the call returning it and whether it's a row looked up, which say who
     * gives it what: for asking what the objects hold. Rows are what their map holds.
     *
     * @param value the value
     * @param method the method it's in
     * @return the objects, {@code null} if it may be one that isn't known
     */
    Map<String, Set<Alloc>> eachOf(AVal value, String method) {
        if (!value.consts().isEmpty() || !value.stored().isEmpty() || mayBeOther(value)) {
            return null;
        }
        final Set<Ref> found = new HashSet<>();
        final boolean outer = siteless;
        siteless = false;
        try {
            for (Ref o : value.objects()) {
                if (o == AVal.RECEIVER) {
                    found.add(o);
                } else if (!(o instanceof AVal.Created c) || !objectsIn(c.site(), found, method) || siteless) {
                    return null;
                }
            }
        } finally {
            siteless = outer;
        }
        final Map<String, Set<Alloc>> result = new TreeMap<>();
        for (int p = 0; p < AVal.MAX_PARAMS && value.params() >>> p != 0; p++) {
            if ((value.params() & 1L << p) != 0 && !addAll(given.objects(p), result)) {
                return null;
            }
        }
        for (Ref o : found) {
            if (o == AVal.RECEIVER) {
                if (!addAll(given.self(), result)) {
                    return null;
                }
            } else if (o instanceof PendingKey k) {
                // by what the method's callers pass: any row
                final List<Ref> rows = rows(k);
                for (Ref r : rows) {
                    if (!addOne(r, result)) {
                        return null;
                    }
                }
                if (rows.isEmpty()) {
                    return null;
                }
            } else if (!addOne(o, result)) {
                return null;
            }
        }
        return found.isEmpty() && value.params() == 0 ? null : result;
    }

    private static boolean addAll(Map<String, Set<Alloc>> objects, Map<String, Set<Alloc>> to) {
        if (objects != null) {
            objects.forEach((type, of) -> to.merge(type, of, MethodInput::eitherSites));
        }
        return objects != null;
    }

    private boolean addOne(Ref o, Map<String, Set<Alloc>> to) {
        if (!(o instanceof Alloc a) || !(origin(a.site()) instanceof Origin.New n)) {
            return false;
        }
        to.merge(n.type(), Set.of(a), MethodInput::eitherSites);
        return true;
    }

    /** The class of an object the method is given, or {@code null}. */
    private String givenType(int site) {
        final String type = typeIn(given.self(), site);
        if (type != null) {
            return type;
        }
        for (Map<String, Set<Alloc>> p : given.objects()) {
            final String t = typeIn(p, site);
            if (t != null) {
                return t;
            }
        }
        return null;
    }

    private static String typeIn(Map<String, Set<Alloc>> objects, int site) {
        if (objects != null) {
            for (Map.Entry<String, Set<Alloc>> e : objects.entrySet()) {
                for (Alloc a : e.getValue()) {
                    if (a.site() == site) {
                        return e.getKey();
                    }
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
        if (value.mayBeThis() && !addSites(given.self(), sites)) {
            return null;
        }
        for (int p = 0; p < AVal.MAX_PARAMS && value.params() >>> p != 0; p++) {
            if ((value.params() & 1L << p) != 0 && !addSites(given.objects(p), sites)) {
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
            if (o == AVal.RECEIVER && addSites(given.self(), sites)) {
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

    private static boolean addSites(Map<String, Set<Alloc>> objects, Set<Integer> to) {
        if (objects == null) {
            return false;
        }
        for (Set<Alloc> of : objects.values()) {
            if (of.isEmpty()) {
                return false;
            }
            for (Alloc a : of) {
                to.add(a.site());
            }
        }
        return true;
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
                if (given.objects(p) == null) {
                    return null;
                }
                types.addAll(given.objects(p).keySet());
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
        if (apart && (receiver.params() != 0 || receiver.mayBeThis())) {
            final List<Integer> sites = sitesOf(receiver, method);
            if (sites != null) {
                final AVal held = reads.held(method, field, sites, value);
                final AVal theirs = held == AVal.NONE ? unknown : held;
                // what's stored from a parameter is followed up from the receiver, where it's this alone
                return tag(theirs, receiver.params() == 0 && !receiver.hasCreated() ? List.of(AVal.RECEIVER)
                        : allocated(sites));
            }
        }
        if (receiver == AVal.PENDING) {
            // Must wait: what any object holds, given for now, would be used before the receiver is known, and
            // may be much more than it holds, e.g. all names of a table one is looked up in
            return AVal.PENDING;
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
                    return unknown.merge(AVal.unknown(List.of(), AVal.TOO_MANY_CONSTANTS), reads.limits());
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
        return other && !held.stored().isEmpty() ? ofFound.merge(unknown, reads.limits()) : ofFound;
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
        return u.kind() != AVal.Cause.LOOKUP && !u.isNull();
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
            // Must wait, see read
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
            theirs = theirs.merge(held == AVal.NONE ? e.getValue().unknown() : held, reads.limits());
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
        } else if (receiver.params() != 0) {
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
                        // Must not be any object's here, even for now, see read (getterOfAnObjectMadeLater)
                        pendingReceiver = true;
                    } else if (receiverObjects == null) {
                        anyObject = true;
                    } else {
                        objects.addAll(receiverObjects);
                        unknownReceiver |= receiverObjects.isEmpty() || otherReceiver;
                    }
                } else if (resolvedAt(o, callee)) {
                    final Heap.Pending pending = reads.pending((PendingKey) o);
                    final AVal key = new AVal(Set.of(), AVal.Completeness.EXACT, pending.params(), Set.of(), Set.of())
                            .inCaller(args, reads.limits());
                    final Set<Ref> rows = new HashSet<>();
                    lookupObjects(pending.lookup(), key, rows, new HashSet<>(), method);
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
        final Set<AVal.StoredParam> kept = AVal.union(Set.of(), stored, reads.limits());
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

    /** Whether a call to a method resolves a tag: the receiver, or a key pending on its parameters. */
    private boolean resolvedAt(Ref o, String callee) {
        return o instanceof AVal.Receiver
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
        return objects(origin, found, visited, in, toIn, via, false);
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
     * Collects the objects an origin may be, possibly asked for their classes.
     *
     * @param origin the origin's site id
     * @param found allocation sites, and pending keys
     * @param visited origins already visited
     * @param in the method whose parameters values are in terms of, after {@code toIn}
     * @param toIn turns a value of the method the origin is in into one of {@code in}
     * @param via the exact call returning the origin, -1 for none yet, -2 for no context
     * @param ofClass whether all must be of known classes: a call nothing is known to return from leaves these
     *        unknown
     * @return {@code false} if the origin's objects aren't known
     */
    private boolean objects(int origin, Set<Ref> found, Set<Integer> visited, String in, UnaryOperator<AVal> toIn,
            int via, boolean ofClass) {
        if (!visited.add(origin)) {
            return true;
        }
        final Origin from = origin(origin);
        if (from instanceof Origin.New) {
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
                } else if (!objects(((AVal.Created) o).site(), found, visited, in, toIn, via, ofClass)) {
                    return false;
                }
            }
            return true;
        }
        if (call.lookup() != null) {
            lookupObjects(origin, toIn.apply(call.lookup().key()), found, visited, in);
            return true;
        }
        if (call.opaque()) {
            // Must be here: a call whose objects' classes nothing names leaves them unknown. Its value can carry
            // no cause but an object made there ("new lib/Md", which onlyAllocations lets through), so this is the
            // one place that sees those classes aren't known.
            siteless = true;
            return !ofClass;
        }
        final String callee = call.callee();
        if (callee == null) {
            return false;
        }
        final AVal r = reads.returned(callee);
        // returns what it's given: those objects aren't followed, its own are
        boolean known = r == null || r.params() == 0;
        final AVal[] args = call.args();
        final UnaryOperator<AVal> inCaller = args == null ? toIn : v -> toIn.apply(v.inCaller(args, reads.limits()));
        // none yet in this round: later rounds add them
        for (int o : new ArrayList<>(reads.returnedObjects(callee))) {
            final boolean here = callee.equals(reads.methodOf(o)); // or read from a field, see objectsIn
            known &= objects(o, found, visited, here ? in : null, here ? inCaller : v -> v, via == -1 ? origin : -2,
                    ofClass);
        }
        return known;
    }

    /**
     * Collects the objects a lookup may return for a key: those stored under its constants, and
     * under keys that aren't known; a pending key for its parameters; for a key that isn't known,
     * all the map holds, each marked as one of them ({@link Alloc#row}).
     *
     * @param lookup the lookup
     */
    private void lookupObjects(int lookup, AVal key, Set<Ref> found, Set<Integer> visited, String in) {
        if (key.params() != 0 && in != null) {
            found.add(reads.pendingKey(new Heap.Pending(lookup, in, key.params())));
        }
        if (openKey(key, in)) {
            final Set<Ref> all = new HashSet<>();
            for (int map : mapsOf(lookup)) {
                // with the origins visited so far: a map may hold what a lookup in it returned
                reads.entries(map).values().forEach(v -> stored(v, all, visited));
                stored(reads.anyKey(map), all, visited); // read with its entries, above
            }
            addRows(all, found);
            return;
        }
        if (key.consts().isEmpty()) {
            return; // no value yet, or the pending key only
        }
        for (int map : mapsOf(lookup)) {
            for (Object k : key.consts()) {
                stored(reads.entries(map).get(k), found, visited);
            }
            stored(reads.anyKey(map), found, visited); // read with its entries, above
        }
    }

    /** Collects the objects a value stored in a map may be, {@code null} if nothing is. */
    private void stored(AVal value, Set<Ref> found, Set<Integer> visited) {
        if (value != null) {
            siteless |= mayBeOther(value);
            for (Ref o : value.objects()) {
                objects(((AVal.Created) o).site(), found, visited, null, x -> x, -2);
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
        final Set<Ref> held = new HashSet<>();
        for (int map : mapsOf(reads.pending(key).lookup())) {
            reads.entries(map).values().forEach(v -> stored(v, held, new HashSet<>()));
            stored(reads.anyKey(map), held, new HashSet<>()); // read with its entries, above
        }
        final Set<Ref> rows = new HashSet<>();
        addRows(held, rows);
        return sorted(rows);
    }

    /**
     * A field's value with its untagged stored parameters tagged with objects. Where these are looked up by a key passed in,
     * the parameters making the key select it.
     */
    private AVal tag(AVal value, List<Ref> objects) {
        final Set<AVal.StoredParam> tagged = new HashSet<>();
        for (AVal.StoredParam p : value.stored()) {
            tagged.add(p.anyObject() ? new AVal.StoredParam(p.method(), p.index(), objects) : p);
        }
        return new AVal(value.consts(), value.completeness(), 0, AVal.union(Set.of(), tagged, reads.limits()), value.objects(),
                selecting(objects), value.causes());
    }

    /** The parameters keys pending among some objects are made from, one bit each. */
    private long selecting(List<Ref> objects) {
        long params = 0;
        for (Ref o : objects) {
            if (o instanceof PendingKey k) {
                params |= reads.pending(k).params();
            }
        }
        return params;
    }

    private static List<Ref> sorted(Collection<Ref> refs) {
        return AVal.sorted(refs);
    }
}
