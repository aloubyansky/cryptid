package io.github.aloubyansky.cryptid.bytecode;

import java.lang.constant.ClassDesc;
import java.lang.constant.ConstantDescs;
import java.lang.constant.MethodTypeDesc;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Deque;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Function;
import java.util.function.UnaryOperator;

import io.github.aloubyansky.cryptid.Limit;
import io.github.aloubyansky.cryptid.bytecode.MethodInterpreter.GivenOnes;
import io.github.aloubyansky.cryptid.program.Calls;
import io.github.aloubyansky.cryptid.program.ClassInfo;

/**
 * What the program's calls give methods: the constants, each with where it's chosen, and the objects, {@code this} among
 * them. A walk up the callers, as far as either is passed on, however many calls lie between. Where a caller passes what
 * it computes or chooses by what it's given itself, it's interpreted with each of its own inputs.
 *
 * <p>
 * A constant is chosen where what decides it is: a caller translating what it's given into another name is
 * no place, the one giving it is. Where several values decide, it's the outermost caller choosing one of them, where all
 * is settled (D31).
 *
 * <p>
 * A method has an input for each different combination of constants and of classes of objects it's given, with all the
 * objects of these: there are as many as different inputs, not as ways to the method. Where only all the objects of
 * {@code this} are asked for ({@link #objectsOfThis}), they're one input.
 *
 * <p>
 * What's found for a method is shared by all that ask for it or for a method it calls. What it's made from grows
 * between rounds of interpreting: it's used for one. Thread-safe.
 *
 * <p>
 * Following constants asks for what objects hold ({@link CallResolver#given}), which asks which objects a method is given.
 * Must be asked of another instance than the one following the constants: it's in the middle of its walk then.
 */
final class MethodInputResolver {

    /** In place of a constant that isn't known. */
    private static final Object UNKNOWN = new Object();

    /** For a call passing nothing its caller is given. */
    private static final Collection<Input> NO_MATTER_WHICH = List.of(new Input(List.of(), MethodInput.NONE));

    /**
     * Where a value is chosen.
     *
     * @param site the call passing it; {@code null} for outside the program, until a call passes it on
     * @param path the calls from there down to the method given it; {@code null} if it was kept in a field on the way
     * @param hit what the site's call was found to choose itself, by the objects it passes, or {@code null}
     * @param open whether it may be another there
     * @param kind why the value isn't known, or not the only one; {@code null} for what the JDK gives, of which nothing is said
     *        where {@code site} is, too
     * @param causes why
     */
    private record Place(Site site, List<Site> path, Hit hit, boolean open, Gap.Kind kind, Set<AVal.Unknown> causes) {

        static Place at(Site site, boolean open, Gap.Kind kind, Set<AVal.Unknown> causes) {
            return new Place(site, List.of(site), null, open, kind, causes);
        }

        boolean isRow() {
            return hit != null && hit.row() != null;
        }

        boolean ofJdk() {
            return site == null && kind == null;
        }

        /** As passed on by a call. */
        Place passedBy(Site by) {
            if (site == null) {
                return at(by, open, kind, causes);
            }
            if (path == null || path.contains(by)) {
                return this;
            }
            final List<Site> longer = new ArrayList<>(path.size() + 1);
            longer.addAll(path);
            longer.add(by);
            return new Place(site, longer, hit, open, kind, causes);
        }

        /** As kept in a field, and read by a call's method: the calls down to what stores it have returned. */
        Place keptFor(Site reader) {
            final Place p = site == null ? passedBy(reader) : this;
            return p.path == null ? p : new Place(p.site, null, p.hit, p.open, p.kind, p.causes);
        }

        Place with(boolean nowOpen, Gap.Kind why) {
            return nowOpen == open && why == kind ? this : new Place(site, path, hit, nowOpen, why, causes);
        }

        Route route() {
            Route r = null;
            for (int i = path == null ? -1 : path.size() - 1; i >= 0; i--) {
                r = new Route(path.get(i), r);
            }
            return r;
        }

        Hit choosing(Object value, boolean orOther) {
            return hit == null ? new Hit(value, site, route(), null, orOther)
                    : new Hit(value, site, hit.route(), hit.servedClass(), orOther, hit.row());
        }

        /** The same place whatever way down from it: the first is kept. */
        @Override
        public boolean equals(Object o) {
            return o instanceof Place p && p.site == site && p.isRow() == isRow() && p.open == open && p.kind == kind;
        }

        @Override
        public int hashCode() {
            return System.identityHashCode(site);
        }
    }

    /** A constant, or {@link #UNKNOWN}, and where it's chosen. */
    private record Alt(Object value, Set<Place> places) {

        Alt or(Alt other) {
            if (places.containsAll(other.places)) {
                return this;
            }
            final Set<Place> both = new LinkedHashSet<>(places);
            both.addAll(other.places);
            return new Alt(value, both);
        }
    }

    /**
     * One of the inputs of a method.
     *
     * @param constants per parameter whose constants are asked about what it's given, {@code null} for the others
     * @param objects the objects asked about, {@link MethodInput#NONE} if none are or none is known
     */
    private record Input(List<Alt> constants, MethodInput objects) {

        Alt get(int param) {
            return constants.get(param);
        }

        /** Whether some constant is known. */
        boolean hasConstant() {
            return constants.stream().anyMatch(a -> a != null && a.value() != UNKNOWN);
        }

        private List<Object> values() {
            final Object[] values = new Object[constants.size()];
            Arrays.setAll(values, p -> constants.get(p) == null ? null : constants.get(p).value());
            return Arrays.asList(values);
        }

        /** With the places and objects of another with the same constants. */
        private Input or(Input other) {
            final Alt[] both = new Alt[constants.size()];
            Arrays.setAll(both, p -> get(p) == null ? null : get(p).or(other.get(p)));
            return new Input(Arrays.asList(both), objects.or(other.objects));
        }

        /** With only known of its constants where they're chosen. */
        private Input unknown() {
            final Alt[] unknown = new Alt[constants.size()];
            Arrays.setAll(unknown, p -> {
                if (get(p) == null) {
                    return null;
                }
                final Set<Place> places = new LinkedHashSet<>();
                get(p).places().forEach(at -> places.add(at.site() == null ? at : at.with(true, Gap.Kind.TOO_MANY)));
                return new Alt(UNKNOWN, places);
            });
            return new Input(Arrays.asList(unknown), objects);
        }
    }

    /**
     * What's asked about a method.
     *
     * @param params the parameters whose constants are, one bit each
     * @param on the class of the object it's called on, {@code null} for any
     * @param used the objects that are
     * @param all whether only all objects together are asked for: none of use once one isn't known
     */
    private record Key(String method, long params, String on, GivenOnes used, boolean all) {
    }

    /** What's known of a method's inputs. */
    private static final class Node {
        final Key key;
        Known inputs;
        /** Those this one's inputs are made into. */
        final Set<Node> readers = new LinkedHashSet<>();
        final Set<Limit> limits = EnumSet.noneOf(Limit.class);
        boolean queued;
        /** Whether its callers were looked at. */
        boolean found;
        /** One isn't known where all are asked for: nothing found further up changes that. */
        boolean unknown;
        /** Given more objects than are told apart: for the same constants they're one input. */
        boolean merged;
        /** Whether a method it needs isn't interpreted yet, or one of those it's made from waits for one. */
        boolean waits;

        Node(Key key) {
            this.key = key;
            this.merged = key.all();
            this.inputs = new Known(null);
        }
    }

    /** The different inputs of a method. */
    private static final class Known {
        /**
         * What an input is told apart by.
         *
         * @param classes {@code null} if objects aren't
         */
        private record Different(List<Object> constants, List<Set<String>> classes) {
        }

        private final Map<Different, Input> inputs = new LinkedHashMap<>();
        private final Set<List<Object>> constants = new HashSet<>();
        private final Set<List<Set<String>>> classes = new HashSet<>();
        /** How many constants each place decided, outside the program if {@code null}. */
        private final Map<Site, Integer> ofPlace = new HashMap<>();
        /** Those known before, while they're made again. */
        private Known before;

        Known(Known before) {
            this.before = before;
            if (before != null) {
                // Must go on counting: made in another order each time, a name growing in a recursion would never end
                ofPlace.putAll(before.ofPlace);
            }
        }

        Collection<Input> all() {
            return inputs.values();
        }

        boolean has(int param, Object value) {
            return all().stream().anyMatch(in -> in.get(param) != null && value.equals(in.get(param).value()));
        }

        /**
         * Adds an input.
         *
         * @param most how many constants one caller may choose
         * @param merged whether objects aren't told apart
         * @return how many constants it would be if they're more: it's added as one that isn't known; 0 otherwise
         */
        int add(Input in, int most, boolean merged) {
            final List<Object> values = in.values();
            if (!constants.contains(values) && (before == null || !before.constants.contains(values))) {
                final Set<Site> sites = new LinkedHashSet<>();
                deciding(in, -1L).forEach(p -> sites.add(p.site()));
                // Must be by caller, not for the method: a helper may have any number of callers, each choosing another
                // name. By those of one caller it ends, e.g. where a method calls itself with a longer name each time
                final int count = sites.stream().mapToInt(s -> ofPlace.getOrDefault(s, 0)).min().orElse(0) + 1;
                if (count > most) {
                    put(in.unknown(), merged);
                    return count;
                }
                sites.forEach(s -> ofPlace.merge(s, 1, Integer::sum));
            }
            put(in, merged);
            return 0;
        }

        void put(Input in, boolean merged) {
            final List<Object> values = in.values();
            constants.add(values);
            List<Set<String>> of = null;
            if (!merged) {
                of = in.objects().classes();
                classes.add(of);
            }
            inputs.merge(new Different(values, of), in, Input::or);
        }

        /** How many different objects are told apart, by class. */
        int objects() {
            return classes.size();
        }

        /** Tells objects apart no longer. */
        void merge() {
            final List<Input> apart = List.copyOf(all());
            inputs.clear();
            classes.clear();
            apart.forEach(in -> put(in, true));
        }
    }

    /**
     * The objects a method is given.
     *
     * @param inputs the different inputs, {@link MethodInput#NONE} among them where a call may give what
     *        isn't known; none if nothing analyzed calls the method with any object
     * @param limited whether some were too many to tell apart
     */
    record Inputs(Collection<MethodInput> inputs, boolean limited) {
    }

    private final Interpreted facts;
    private final Calls program;
    private final CallResolver objects;
    private final ObjectCalls rows;
    private final Function<String, List<Site>> sitesOf;
    private final Map<Key, Node> nodes = new HashMap<>();
    private final Deque<Node> queue = new ArrayDeque<>();
    private final Map<CallSite, Valued[]> valued = new IdentityHashMap<>();
    private final Map<CallSite, Site> sites = new IdentityHashMap<>();

    /**
     * Starts with nothing known.
     *
     * @param facts interprets methods with what they're given
     * @param program which calls may run a method
     * @param objects resolves what objects are given
     * @param sitesOf the call sites reaching a method, by its declaring key, in {@link Site#ORDER}
     */
    MethodInputResolver(Interpreted facts, Calls program, CallResolver objects, Function<String, List<Site>> sitesOf) {
        this.facts = facts;
        this.program = program;
        this.objects = objects;
        this.rows = new ObjectCalls(objects);
        this.sitesOf = sitesOf;
    }

    /** The constants parameters are given, see {@link CallResolver#resolve(String, long, String, Gaps)}. */
    synchronized List<Hit> resolve(String method, long params, String on, Gaps gaps) {
        final Gaps found = gaps == null ? new Gaps() : gaps;
        final Map<List<Object>, Hit> hits = new LinkedHashMap<>();
        for (long rest = params; rest != 0; rest &= rest - 1) {
            // each apart: which are given together doesn't matter
            final int p = Long.numberOfTrailingZeros(rest);
            final Node n = ask(method, 1L << p, on);
            found.limited(n.limits);
            for (Input in : n.inputs.all()) {
                if (in.get(p) == null) {
                    continue;
                }
                final Object value = in.get(p).value();
                in.get(p).places().forEach(at -> add(method, value, at, hits, found));
            }
        }
        return new ArrayList<>(hits.values());
    }

    /** Adds what's given at a place: a constant, or that it isn't known. */
    private static void add(String method, Object value, Place at, Map<List<Object>, Hit> hits, Gaps gaps) {
        if (at.ofJdk()) {
            return;
        }
        if (value == UNKNOWN) {
            gaps.add(at.kind(), at.site() == null ? method : at.site().callerMethod(), at.site(), at.route(), at.causes());
        } else {
            add(hits, value, at, at.open());
        }
    }

    private static void add(Map<List<Object>, Hit> hits, Object value, Place at, boolean orOther) {
        hits.computeIfAbsent(Arrays.asList(value, at.site(), at.isRow(), orOther), k -> at.choosing(value, orOther));
    }

    /** Where constants a method's parameters select are chosen, see {@link CallResolver#select}. */
    synchronized Selected select(String method, long selectors, Set<Object> consts, boolean open, CallSite call, int arg) {
        final long naming = naming(method, selectors);
        if (naming == 0) {
            // selected by objects' state, e.g. a message's: chosen where the mapping is
            return Selected.atCallOnly();
        }
        // the objects given with them, where a name may be of one given with others
        final Node n = ask(method, naming, null, consts.size() > 1 ? objectsBeside(method, naming) : GivenOnes.NONE);
        final Set<Limit> limits = EnumSet.noneOf(Limit.class);
        limits.addAll(n.limits);
        final Gaps gaps = new Gaps();
        final Map<List<Object>, Hit> hits = new LinkedHashMap<>();
        boolean atCall = false;
        boolean all = true;
        for (Input in : n.inputs.all()) {
            final CallSite now = given(method, in, call, limits);
            if (now == null) {
                // not called with these
                continue;
            }
            Set<Object> chosen = consts;
            boolean orOther = open;
            final AVal v = now.args[arg];
            if (now != call && (!v.consts().isEmpty() || v.completeness() == AVal.Completeness.EXACT)) {
                chosen = v.consts();
                if (!open && !consts.containsAll(chosen)) {
                    // Must not add any: consts are of the objects callers give, which this isn't interpreted with
                    chosen = new LinkedHashSet<>(chosen);
                    chosen.retainAll(consts);
                }
                // Must stay as it is where only objects are known: they leave names out, whether it may be another was asked
                // of all that the value is made of
                orOther = !in.hasConstant() ? open
                        : v.completeness() != AVal.Completeness.EXACT || (v.params() & ~nulls(in)) != 0
                                || !v.stored().isEmpty();
            }
            all &= !orOther && !chosen.isEmpty();
            final Set<Place> deciding = deciding(in, -1L);
            for (Alt a : in.constants()) {
                for (Place at : a == null ? Set.<Place> of() : a.places()) {
                    if (at.ofJdk()) {
                        continue;
                    }
                    if (at.site() == null) {
                        // chosen outside the analyzed code: where the constants are
                        atCall = true;
                        gaps.add(Gap.Kind.UNKNOWN, method, null, null, at.causes());
                    } else if (a.value() == UNKNOWN && !at.causes().isEmpty() && !isNull(at)) {
                        // also on the way down from where the rest is chosen: it's why the name isn't known
                        gaps.add(Gap.Kind.OPEN, at.site().callerMethod(), at.site(), at.route(), at.causes());
                    }
                }
            }
            for (Place at : deciding) {
                for (Object c : at.site() == null ? Set.of() : chosen) {
                    add(hits, c, at, orOther);
                }
            }
        }
        return new Selected(new ArrayList<>(hits.values()), atCall, gaps.list(), all && !atCall, limits);
    }

    /** The constants parameters are given where others select them, see {@link CallResolver#resolveSelected}. */
    synchronized List<Hit> resolveSelected(String method, long params, long selectors, CallSite call, int arg, Gaps gaps) {
        final long naming = naming(method, selectors);
        if (naming == 0) {
            return resolve(method, params, null, gaps);
        }
        final Set<Limit> limits = EnumSet.noneOf(Limit.class);
        final Map<List<Object>, Hit> hits = new LinkedHashMap<>();
        for (long rest = params; rest != 0; rest &= rest - 1) {
            final int p = Long.numberOfTrailingZeros(rest);
            final Node n = ask(method, naming | 1L << p, null);
            limits.addAll(n.limits);
            for (Input in : n.inputs.all()) {
                final Alt a = in.get(p);
                final CallSite now = a == null ? null : given(method, in, call, limits);
                if (now != null && (now == call || mayBe(now.args[arg], p, a.value()))) {
                    for (Place at : a.places()) {
                        // null is no name: what's used in its place is among the constants, said where they're chosen
                        if (a.value() != UNKNOWN || !isNull(at)) {
                            add(method, a.value(), at, hits, gaps);
                        }
                    }
                }
            }
        }
        gaps.limited(limits);
        return new ArrayList<>(hits.values());
    }

    /** Whether what's given at a place is {@code null}, which isn't known as a constant is. */
    private static boolean isNull(Place at) {
        return !at.causes().isEmpty() && AVal.onlyNull(at.causes());
    }

    /** The parameters an input gives {@code null} only, one bit each. */
    private static long nulls(Input in) {
        long result = 0;
        for (int p = 0; p < in.constants().size() && p < AVal.MAX_PARAMS; p++) {
            final Alt a = in.get(p);
            if (a != null && a.value() == UNKNOWN && !a.places().isEmpty()
                    && a.places().stream().allMatch(MethodInputResolver::isNull)) {
                result |= 1L << p;
            }
        }
        return result;
    }

    /** Whether a value of a method interpreted with an input may be what it's given for a parameter. */
    private static boolean mayBe(AVal v, int param, Object given) {
        return given == UNKNOWN ? (v.params() & 1L << param) != 0
                : v.consts().contains(given) || (v.params() & 1L << param) != 0
                        || v.completeness() == AVal.Completeness.TOO_MANY;
    }

    /** What of fields a value may be with what callers give, see {@link CallResolver#storedSelected}. */
    synchronized Set<AVal.StoredParam> storedSelected(String method, long selectors, CallSite call, int arg) {
        final long naming = naming(method, selectors);
        if (naming == 0) {
            return null;
        }
        final Set<AVal.StoredParam> result = new HashSet<>();
        for (Input in : ask(method, naming, null).inputs.all()) {
            final CallSite now = given(method, in, call, EnumSet.noneOf(Limit.class));
            if (now == call || now != null && now.args[arg].causes().contains(AVal.TOO_MANY_STORED)) {
                return null;
            }
            if (now != null) {
                result.addAll(now.args[arg].stored());
            }
        }
        return result;
    }

    /** What the rows of maps hold that keys a method's callers pass pick, see {@link CallResolver#selectRows}. */
    synchronized Selected selectRows(String method, long selectors, CallSite call, int arg) {
        final long naming = naming(method, selectors);
        if (naming == 0) {
            return Selected.atCallOnly();
        }
        final Node n = ask(method, naming, null);
        final Set<Limit> limits = EnumSet.noneOf(Limit.class);
        limits.addAll(n.limits);
        final Gaps gaps = new Gaps();
        final Map<List<Object>, Hit> hits = new LinkedHashMap<>();
        boolean anyRow = false;
        for (Input in : n.inputs.all()) {
            final CallSite now = given(method, in, call, limits);
            if (now == null) {
                // not called with these
                continue;
            }
            final AVal v = now.args[arg];
            final List<Hit> named = new ArrayList<>();
            final Set<AVal.StoredParam> rest = new HashSet<>();
            final Gaps ofRow = new Gaps();
            if (now != call && !v.looksUp()) {
                final Set<AVal.StoredParam> visited = new HashSet<>();
                for (AVal.StoredParam s : v.stored()) {
                    rows.expand(s, visited, named, rest, ofRow, method);
                }
            }
            final Set<Place> deciding = deciding(in, -1L);
            if (now == call || v.looksUp() || v.params() != 0 || !rest.isEmpty()
                    || deciding.stream().allMatch(at -> at.site() == null)) {
                // the key isn't known, or what's in its row comes from elsewhere still
                anyRow = true;
                continue;
            }
            final boolean orOther = v.completeness() != AVal.Completeness.EXACT && !v.orOnlyNull() || !ofRow.list().isEmpty();
            final Set<Object> names = new LinkedHashSet<>(v.consts());
            named.forEach(h -> names.add(h.value()));
            for (Place at : deciding) {
                if (at.site() == null) {
                    anyRow = true;
                    continue;
                }
                for (Object c : names) {
                    add(hits, c, at, orOther);
                }
                if (orOther) {
                    gaps.add(names.isEmpty() ? Gap.Kind.UNKNOWN : Gap.Kind.OPEN, at.site().callerMethod(), at.site(),
                            at.route(),
                            v.causes());
                }
            }
            for (Gap g : ofRow.list()) {
                gaps.add(g.kind(), g.method(), g.at(), g.route(), g.causes());
            }
        }
        return new Selected(new ArrayList<>(hits.values()), anyRow, gaps.list(), !anyRow, limits);
    }

    /**
     * The places deciding what's made of an input: where parts of it are chosen, without those on the way down
     * from another, which only add to what's settled there.
     *
     * @param params the parameters deciding, one bit each
     */
    private static Set<Place> deciding(Input in, long params) {
        final Set<Place> all = new LinkedHashSet<>();
        for (int p = 0; p < in.constants().size() && p < AVal.MAX_PARAMS; p++) {
            if (in.get(p) != null && (params & 1L << p) != 0) {
                in.get(p).places().stream().filter(at -> !at.ofJdk()).forEach(all::add);
            }
        }
        if (all.size() < 2) {
            return all;
        }
        final Set<Place> outermost = new LinkedHashSet<>(all);
        outermost.removeIf(at -> at.site() != null && all.stream().anyMatch(
                o -> o.site() != null && o.site() != at.site() && o.path() != null && o.path().contains(at.site())));
        // methods calling each other: each is on the way down from the others
        return outermost.isEmpty() ? all : outermost;
    }

    /**
     * A call as its method makes it with an input.
     *
     * @return the call itself if nothing of the input is known, or the method can't be interpreted with it; {@code null}
     *         if it isn't made then
     */
    private CallSite given(String method, Input in, CallSite call, Set<Limit> limits) {
        final Object[] constants = new Object[in.constants().size()];
        boolean any = false;
        for (int p = 0; p < constants.length; p++) {
            if (in.get(p) != null && in.get(p).value() != UNKNOWN) {
                constants[p] = in.get(p).value();
                any = true;
            }
        }
        // of a method nothing calls nothing is known: what it does still counts where the constants are chosen in it
        final MethodInput objects = in.objects().isNobodys() ? MethodInput.NONE : in.objects();
        final List<CallSite> calls = !any && !objects.hasObjects() || call.index < 0 ? null
                : facts.callsGiven(method, any ? objects.with(Arrays.asList(constants)) : objects, limits);
        if (calls == null) {
            return call;
        }
        for (CallSite cs : calls) {
            if (cs.index == call.index) {
                return cs;
            }
        }
        return null;
    }

    /** The objects a method uses, but for parameters whose constants are asked about, e.g. an enum's. */
    private GivenOnes objectsBeside(String method, long params) {
        final GivenOnes used = facts.objectsUsed(method);
        return new GivenOnes(used.self(), used.params() & ~params);
    }

    /**
     * The objects the calls reaching a method give it. The question asked is open if that isn't known yet.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @param used the objects asked for
     * @return its inputs
     */
    synchronized Inputs inputsOf(String method, GivenOnes used) {
        final Node n = ask(method, 0, null, used);
        final List<MethodInput> inputs = new ArrayList<>(n.inputs.all().size());
        for (Input in : n.inputs.all()) {
            if (!in.objects().isNobodys()) {
                inputs.add(in.objects());
            }
        }
        return new Inputs(inputs, n.limits.contains(Limit.INPUTS_PER_METHOD));
    }

    /**
     * The objects a method is called on, by class. The question asked is open if that isn't known yet.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @return the sites creating them, {@link MethodInput#ANY} where not known; empty if nothing calls
     *         it on any; {@code null} if one may be of any class
     */
    synchronized Map<String, Set<AVal.Alloc>> objectsOfThis(String method) {
        final Node n = ask(node(new Key(method, 0, null, new GivenOnes(true, 0), true)));
        if (n.unknown) {
            return null;
        }
        Map<String, Set<AVal.Alloc>> result = Map.of();
        for (Input in : n.inputs.all()) {
            result = MethodInput.either(result, in.objects().self());
        }
        return result;
    }

    /**
     * The parameters among some whose value can name a choice: of types a caller can pass a
     * constant of, {@code String}, {@code int}, {@code boolean} and enums. A choice by an object's state, e.g. a
     * message's, isn't made where the object is passed.
     */
    private long naming(String method, long params) {
        if (params == 0) {
            return 0;
        }
        final List<ClassDesc> types = parameters(method);
        long result = 0;
        for (int p = 0; p < types.size() && p < AVal.MAX_PARAMS; p++) {
            if ((params & 1L << p) != 0 && namesChoice(types.get(p).descriptorString())) {
                result |= 1L << p;
            }
        }
        return result;
    }

    private boolean namesChoice(String descriptor) {
        if (descriptor.equals("I") || descriptor.equals("Z") || descriptor.equals("Ljava/lang/String;")) {
            return true;
        }
        if (!descriptor.startsWith("L")) {
            return false;
        }
        final ClassInfo info = program.classes().get(descriptor.substring(1, descriptor.length() - 1));
        return info != null && "java/lang/Enum".equals(info.superclass());
    }

    private static List<ClassDesc> parameters(String method) {
        return MethodTypeDesc.ofDescriptor(method.substring(method.indexOf('('))).parameterList();
    }

    private static String ownerOf(String method) {
        return method.substring(0, method.indexOf('.'));
    }

    // ---- the walk ----

    private Node ask(String method, long params, String on) {
        return ask(method, params, on, GivenOnes.NONE);
    }

    private Node ask(String method, long params, String on, GivenOnes used) {
        return ask(node(key(method, params, on, used, false)));
    }

    /** Goes up the callers until everything about a method is found, or that it can't be known. */
    private Node ask(Node asked) {
        while (!queue.isEmpty() && !asked.unknown) {
            final Node n = queue.remove();
            n.queued = false;
            if (n.unknown || n != asked && n.key.all() && !n.found && n.readers.stream().allMatch(r -> r.unknown)) {
                // nobody needs it; it's queued again if somebody does
                continue;
            }
            n.found = true;
            if (find(n)) {
                n.readers.forEach(this::queue);
            }
        }
        if (asked.waits && !asked.unknown) {
            facts.leaveOpen();
        }
        return asked;
    }

    private void queue(Node n) {
        if (!n.queued) {
            n.queued = true;
            queue.add(n);
        }
    }

    private Key key(String method, long params, String on, GivenOnes used, boolean all) {
        // a method of an unrelated class stores into another object than its own, e.g. a builder
        // into what it builds: which one its calls are on says nothing of the object read
        return new Key(method, params, on != null && program.mayBeBoth(on, ownerOf(method)) ? on : null, used, all);
    }

    private Node node(Key key) {
        final Node n = nodes.computeIfAbsent(key, Node::new);
        if (!n.found && !n.unknown) {
            queue(n);
        }
        return n;
    }

    /** One that another is made from: made again when it grows. */
    private Node read(Node by, String method, long params, String on, GivenOnes used) {
        final Node n = node(key(method, params, on, used, by.key.all()));
        n.readers.add(by);
        by.waits |= n.waits && !n.unknown;
        by.limits.addAll(n.limits);
        return n;
    }

    /** Finds a method's inputs from what's known of its callers'; whether there's more than before. */
    private boolean find(Node n) {
        final boolean waited = n.waits;
        final int limited = n.limits.size();
        final Known found = new Known(n.inputs);
        // asked apart: whether these wait for a method says nothing of the question's other parts
        final boolean complete = facts.ask(() -> {
            fill(n, found);
            return true;
        }).isPresent();
        // not with |= of the question: filling in sets it, too
        n.waits |= !complete;
        found.before = null;
        if (n.unknown) {
            // nor is what it passes on
            n.inputs = new Known(null);
            n.inputs.put(new Input(Arrays.asList(new Alt[parameters(n.key.method()).size()]), MethodInput.NONE), true);
            return true;
        }
        final boolean grown = n.waits != waited || n.limits.size() != limited || !found.inputs.equals(n.inputs.inputs);
        n.inputs = found;
        return grown;
    }

    private void fill(Node n, Known found) {
        final String method = n.key.method();
        final boolean jdkMayCall = program.jdkMayCall(method);
        if (jdkMayCall && n.key.all()) {
            n.unknown = true;
            return;
        }
        boolean called = false;
        for (String source : program.named(method)) {
            for (Site s : sitesOf.apply(source)) {
                // the method calling a supertype's declaration of itself, super.m(...), reaches
                // that declaration, not the method
                if ((source.equals(method) || !s.callerMethod().equals(method))
                        && program.mayRun(s.call().receiverTypes(), method)
                        && (n.key.on() == null || mayBeOn(s, n.key.on()))) {
                    called = true;
                    give(n, s, found);
                    if (n.unknown) {
                        return;
                    }
                }
            }
        }
        if (!called || jdkMayCall) {
            // Must be for the JDK's calls, too: what's unknown in the method beside what it's given would be lost
            final Alt[] in = new Alt[parameters(method).size()];
            final Alt outside = new Alt(UNKNOWN, Set.of(new Place(null, List.of(), null, true,
                    called ? null : Gap.Kind.UNKNOWN, Set.of(AVal.Unknown.of(AVal.Cause.NO_CALLERS, method, method, -1)))));
            for (int p = 0; p < in.length && p < AVal.MAX_PARAMS; p++) {
                in[p] = (n.key.params() & 1L << p) != 0 ? outside : null;
            }
            // Must be unknown where the JDK may call it, whether or not the program does: of a method nothing calls, what it
            // passes on is no object, and the others given there would be taken for all
            add(n, found, new Input(Arrays.asList(in),
                    jdkMayCall || n.key.used().none() ? MethodInput.NONE : MethodInput.nobody(method)), Integer.MAX_VALUE);
        }
    }

    /** Adds an input, as one with others if they're more than are told apart. */
    private void add(Node n, Known found, Input in, int most) {
        final int constants = found.add(in, most, n.merged);
        if (constants != 0) {
            limited(n, Limit.INPUTS_PER_CALLER, constants);
        }
        if (found.objects() > facts.limits().of(Limit.INPUTS_PER_METHOD)) {
            merge(n, found, found.objects());
        }
    }

    private void merge(Node n, Known found, long count) {
        limited(n, Limit.INPUTS_PER_METHOD, count);
        n.merged = true;
        found.merge();
    }

    private void limited(Node n, Limit limit, long count) {
        facts.limits().reached(limit, (int) count, n.key.method());
        n.limits.add(limit);
    }

    /** Whether a call's receiver is the caller's own, e.g. of {@code super(...)}, and nothing else. */
    private static boolean onItself(Site site) {
        final AVal r = site.call().receiver();
        return !site.call().isStatic() && r.mayBeThis() && !r.hasCreated() && r.params() == 0 && r.stored().isEmpty();
    }

    /** Whether a call may be on an object of a class, by the classes alone. */
    private boolean mayBeOn(Site site, String type) {
        if (site.call().isStatic()) {
            return true;
        }
        if (onItself(site)) {
            return program.mayBeBoth(type, ownerOf(site.callerMethod()));
        }
        final Set<String> types = site.call().receiverTypes();
        return types == null ? program.mayBeBoth(type, site.call().owner())
                : types.stream().anyMatch(t -> program.mayBeBoth(type, t));
    }

    /** Adds what a call gives a method, for each input of its caller that matters. */
    private void give(Node n, Site s, Known found) {
        final String caller = s.callerMethod();
        final Arg[] args = s.args();
        long above = 0;
        boolean decided = false;
        for (int p = 0; p < args.length && p < AVal.MAX_PARAMS; p++) {
            if (args[p] != null && (n.key.params() & 1L << p) != 0) {
                final long naming = naming(caller, args[p].value().selectors());
                decided |= naming != 0;
                above |= args[p].value().params() | naming;
            }
        }
        final GivenOnes objectsAbove = passedOn(s.call(), n.key.used());
        // a constructor calling another, or a setter, is on the same object. A copy: a method may call itself
        final Collection<Input> outer = above == 0 && objectsAbove.none() ? NO_MATTER_WHICH
                : List.copyOf(read(n, caller, above, n.key.on() != null && onItself(s) ? n.key.on() : null, objectsAbove).inputs
                        .all());
        for (Input in : outer) {
            final Collection<MethodInput> objectsGiven = objects(n, s, in.objects(), found);
            final CallSite now = objectsGiven.isEmpty() ? null
                    : decided ? given(caller, in, s.call(), n.limits)
                            : forObjects(s.call(), n.key.params(), n.limits);
            if (now == null) {
                // not called with these
                continue;
            }
            final Site then = now == s.call() ? s
                    : Callers.site(new Call(s.caller(), now, s.artifact(), ""), new ObjectCalls(objects));
            combine(n, s, then, in, objectsGiven, found);
            if (n.unknown) {
                return;
            }
        }
    }

    /** The objects its method is given that a call passes on as some it gives. */
    private static GivenOnes passedOn(CallSite call, GivenOnes used) {
        boolean self = used.self() && !call.isStatic() && call.receiver().mayBeThis();
        long params = !used.self() || call.isStatic() ? 0 : call.receiver().params();
        for (int p = 0; p < call.args.length && p < AVal.MAX_PARAMS; p++) {
            if ((used.params() & 1L << p) != 0) {
                self |= call.args[p].mayBeThis();
                params |= call.args[p].params();
            }
        }
        return self || params != 0 ? new GivenOnes(self, params) : GivenOnes.NONE;
    }

    /**
     * The objects a call gives a method, its caller being given some itself: each class apart, as far as they're told apart.
     *
     * @return none if the call doesn't reach the method with these
     */
    private Collection<MethodInput> objects(Node n, Site s, MethodInput outer, Known found) {
        final GivenOnes used = n.key.used();
        if (used.none()) {
            return List.of(MethodInput.NONE);
        }
        final CallSite call = s.call();
        Map<String, Set<AVal.Alloc>> self = !used.self() || call.isStatic() ? null : objects(n, s, call.receiver(), outer);
        if (self != null && !self.isEmpty() && !call.special) {
            // an object whose class overrides the method doesn't get here
            final Map<String, Set<AVal.Alloc>> running = new TreeMap<>();
            for (Map.Entry<String, Set<AVal.Alloc>> e : self.entrySet()) {
                if (program.mayRun(Set.of(e.getKey()), n.key.method())) {
                    running.put(e.getKey(), e.getValue());
                }
            }
            if (running.isEmpty()) {
                return List.of();
            }
            self = running;
        }
        @SuppressWarnings("unchecked")
        final Map<String, Set<AVal.Alloc>>[] args = new Map[call.args.length];
        boolean any = used.self() && (self == null || !self.isEmpty());
        boolean lacks = used.self() && self == null;
        for (int p = 0; p < args.length && p < AVal.MAX_PARAMS; p++) {
            if ((used.params() & 1L << p) != 0) {
                args[p] = objects(n, s, call.args[p], outer);
                any |= args[p] == null || !args[p].isEmpty();
                lacks |= args[p] == null;
            }
        }
        if (!any) {
            // only what a method nothing calls is given
            return List.of(MethodInput.nobody(n.key.method()));
        }
        if (n.key.all()) {
            n.unknown |= lacks;
            return List.of(MethodInput.ofObjects(self, args));
        }
        self = self != null && self.isEmpty() ? null : self;
        long count = self == null ? 1 : self.size();
        for (int p = 0; p < args.length; p++) {
            if (args[p] != null && args[p].isEmpty()) {
                args[p] = null;
            }
            count = args[p] == null ? count : Math.min(Integer.MAX_VALUE, count * args[p].size());
        }
        final MethodInput together = MethodInput.ofObjects(self, args);
        if (!n.merged && count > facts.limits().of(Limit.INPUTS_PER_METHOD)) {
            merge(n, found, count);
        }
        return n.merged ? List.of(together) : together.eachClassApart();
    }

    private Map<String, Set<AVal.Alloc>> objects(Node n, Site s, AVal value, MethodInput outer) {
        return n.key.all() ? facts.eachOf(value, s.callerMethod(), outer) : facts.objectsOf(value, outer);
    }

    /** An argument valued for the objects callers give, see {@link #forObjects}. */
    private record Valued(AVal value, Set<Limit> limits, boolean waits) {
    }

    /**
     * A call with the arguments asked about valued for the objects callers give its method, as those of a crypto call
     * are: what other objects of their classes hold isn't passed here. Only where that may be among what's known: which
     * objects a method is given takes its callers interpreted, for which there's to be a reason.
     *
     * @param params the arguments asked about, one bit each
     * @return the call itself if they're the same
     */
    private CallSite forObjects(CallSite call, long params, Set<Limit> limits) {
        CallSite now = call;
        for (int p = 0; p < call.args.length && p < AVal.MAX_PARAMS; p++) {
            final AVal alone = call.args[p];
            final boolean any = alone.stored().stream().anyMatch(AVal.StoredParam::anyObject);
            if ((params & 1L << p) == 0 || alone.consts().size() < 2 && !any) {
                continue;
            }
            final Valued[] known = valued.computeIfAbsent(call, k -> new Valued[call.args.length]);
            if (known[p] == null) {
                known[p] = forObjects(call, p);
            }
            limits.addAll(known[p].limits());
            if (known[p].waits()) {
                facts.leaveOpen();
            }
            if (known[p].value() != alone) {
                if (now == call) {
                    now = call.copy();
                    now.args = call.args.clone();
                }
                now.args[p] = known[p].value();
            }
        }
        return now;
    }

    private Valued forObjects(CallSite call, int arg) {
        final AVal alone = call.args[arg];
        final AVal[] found = new AVal[1];
        final Gaps gaps = new Gaps();
        final boolean complete = facts.ask(() -> {
            found[0] = objects.given(call, arg, gaps);
            return true;
        }).isPresent();
        final AVal v = found[0];
        // Must not be taken where it's of an object some caller doesn't know: what any of its class holds would be passed
        // on as if given here, and by each copy made of one again
        final boolean guess = v.stored().stream().anyMatch(AVal.StoredParam::anyObject)
                && alone.stored().stream().noneMatch(AVal.StoredParam::anyObject);
        final boolean same = v.consts().equals(alone.consts()) && v.stored().equals(alone.stored())
                && v.params() == alone.params() && v.completeness() == alone.completeness();
        return new Valued(guess || same ? alone : v, gaps.limits(), !complete);
    }

    /**
     * The one site of a call. Must be one: places are told apart by it, and inputs of methods calling each other would
     * have new ones each time they're made, without end.
     */
    private Site one(Site site) {
        return sites.computeIfAbsent(site.call(), k -> site);
    }

    /** Adds each combination of what a call passes for the parameters asked about. */
    private void combine(Node n, Site s, Site then, Input in, Collection<MethodInput> objectsGiven, Known found) {
        final int most = facts.limits().of(Limit.INPUTS_PER_CALLER);
        final Alt[] none = new Alt[s.args().length];
        List<Alt[]> each = new ArrayList<>();
        each.add(none);
        long count = 1;
        final Alt[] any = none.clone();
        for (int p = 0; p < none.length && p < AVal.MAX_PARAMS; p++) {
            if (s.args()[p] == null || (n.key.params() & 1L << p) == 0) {
                continue;
            }
            final Collection<Alt> alts = passed(n, s, then, p, in);
            any[p] = alts.stream().reduce(Alt::or).orElse(null);
            count = Math.min(Integer.MAX_VALUE, count * alts.size());
            final List<Alt[]> next = new ArrayList<>();
            for (Alt[] so : count > most ? List.<Alt[]> of() : each) {
                for (Alt a : alts) {
                    final Alt[] more = so.clone();
                    more[p] = a;
                    next.add(more);
                }
            }
            each = next;
        }
        if (count > most) {
            limited(n, Limit.INPUTS_PER_CALLER, count);
            each = List.<Alt[]> of(new Input(Arrays.asList(any), MethodInput.NONE).unknown().constants().toArray(new Alt[0]));
        }
        for (Alt[] so : each) {
            for (MethodInput of : objectsGiven) {
                add(n, found, new Input(Arrays.asList(so), of), most);
            }
        }
    }

    private static void put(Map<Object, Alt> to, Object value, Set<Place> places) {
        if (!places.isEmpty()) {
            to.merge(value, new Alt(value, places), Alt::or);
        }
    }

    /**
     * What an argument may be.
     *
     * @param s the call
     * @param then the call as its caller makes it with the input
     * @param in the caller's input
     */
    private Collection<Alt> passed(Node n, Site s, Site then, int p, Input in) {
        final Map<Object, Alt> found = new LinkedHashMap<>();
        final Arg a = then.args()[p];
        final AVal.Passed v = a.value();
        final boolean open = v.completeness() != AVal.Completeness.EXACT;
        final Gap.Kind gap = v.isEmpty() && a.chosen().isEmpty() && a.gaps().isEmpty() ? Gap.Kind.UNKNOWN
                : v.completeness() == AVal.Completeness.TOO_MANY ? Gap.Kind.TOO_MANY : open ? Gap.Kind.OPEN : null;
        final Place here = Place.at(s, open, gap, v.causes());
        Set<Object> named = null;
        if (v.consts().isEmpty() && v.params() == 0 && v.stored().isEmpty()) {
            named = facts.constantsOf(then.call().args[p]);
        }
        final boolean isNamed = named != null && !named.isEmpty();
        if (gap != null && !isNamed) {
            put(found, UNKNOWN, Set.of(here));
        }
        final Collection<Object> consts = isNamed ? named : v.consts();
        if (!consts.isEmpty()) {
            // chosen here, or where what selects it is
            final long selectors = s.args()[p].value().selectors();
            boolean selected = false;
            for (int k = 0; k < in.constants().size() && k < AVal.MAX_PARAMS; k++) {
                selected |= in.get(k) != null && (selectors & 1L << k) != 0;
            }
            final Set<Place> at = new LinkedHashSet<>();
            final Set<Place> again = new LinkedHashSet<>();
            for (Place d : selected ? deciding(in, selectors) : Set.of(here)) {
                (selected && d.path() != null && d.path().contains(s) ? again : at)
                        .add(!selected || d.site() == null ? here : d.passedBy(s).with(open, d.kind()));
            }
            for (Object c : consts) {
                put(found, c, at);
                if (again.isEmpty()) {
                    continue;
                }
                if (n.inputs.has(p, c)) {
                    put(found, c, again);
                } else {
                    // made by this call from what it made before: how often isn't known, nor what comes of it
                    put(found, UNKNOWN, Set.of(Place.at(s, true, Gap.Kind.OPEN,
                            Set.of(AVal.Unknown.of(AVal.Cause.COMPUTED, "recursion", s.callerMethod(), s.line())))));
                }
            }
        }
        for (int k = 0; k < in.constants().size() && k < AVal.MAX_PARAMS; k++) {
            if (in.get(k) != null && (v.params() & 1L << k) != 0) {
                put(found, in.get(k).value(), places(in.get(k), at -> at.passedBy(s)));
            }
        }
        // looked up by what the caller is given: who chose the key chose the row
        final Set<Place> byKey = new LinkedHashSet<>();
        if (s.call().args[p].looksUp() && !then.call().args[p].looksUp()) {
            deciding(in, s.args()[p].value().selectors()).stream().filter(d -> d.site() != null)
                    .forEach(d -> byKey.add(d.passedBy(s).with(open, d.kind())));
        }
        for (Hit c : a.chosen()) {
            final Hit h = new Hit(c.value(), one(c.site()), c.route(), c.servedClass(), c.open(), c.row());
            if (!byKey.isEmpty()) {
                put(found, h.value(), byKey);
                continue;
            }
            final Hit x = h.row() == null ? h : h.passedBy(s, new Route(s, null));
            put(found, h.value(), Set.of(new Place(x.site(), null, x, x.open(), null, Set.of())));
        }
        for (Gap g : a.gaps()) {
            // looked up by the caller: what isn't known there is its call's
            put(found, UNKNOWN, Set.of(g.at() == null ? Place.at(s, true, g.kind(), g.causes())
                    : new Place(one(g.at()), null, null, true, g.kind(), g.causes())));
        }
        for (AVal.StoredParam stored : v.stored()) {
            kept(n, s, stored, found);
        }
        return found.values();
    }

    private static Set<Place> places(Alt of, UnaryOperator<Place> as) {
        final Set<Place> at = new LinkedHashSet<>();
        for (Place p : of.places()) {
            if (!p.ofJdk()) {
                at.add(as.apply(p));
            }
        }
        return at;
    }

    /** Adds what a field passed on holds: what the callers of the method storing it give that. */
    private void kept(Node n, Site s, AVal.StoredParam stored, Map<Object, Alt> found) {
        final int p = stored.index();
        final Collection<Input> given = List
                .copyOf(read(n, stored.method(), 1L << p, stored.readOn(), GivenOnes.NONE).inputs.all());
        // Any object may be kept there, e.g. a pair's, and it isn't known which one is read: what's put into the others has
        // nothing to do with this call, so only constants are taken, and the rest is one gap here
        final boolean anyObject = parameters(stored.method()).get(p).equals(ConstantDescs.CD_Object);
        boolean unknown = false;
        boolean known = false;
        for (Input in : given) {
            final Alt a = in.get(p);
            if (a == null) {
                continue;
            }
            if (anyObject && a.value() == UNKNOWN) {
                unknown = true;
                continue;
            }
            known = true;
            put(found, a.value(), places(a, at -> at.keptFor(s)));
        }
        if (unknown) {
            put(found, UNKNOWN, Collections.singleton(Place.at(s, true, known ? Gap.Kind.OPEN : Gap.Kind.UNKNOWN,
                    Set.of(AVal.Unknown.of(AVal.Cause.FIELD, stored.method(), s.callerMethod(), s.line())))));
        }
    }
}
