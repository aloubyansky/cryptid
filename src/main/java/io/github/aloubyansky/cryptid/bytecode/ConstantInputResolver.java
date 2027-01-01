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
import java.util.function.Function;
import java.util.function.UnaryOperator;

import io.github.aloubyansky.cryptid.Limit;
import io.github.aloubyansky.cryptid.program.Calls;
import io.github.aloubyansky.cryptid.program.ClassInfo;

/**
 * The constants the program's calls give methods, each with where it's chosen: a walk up the callers, as
 * far as values are passed on, {@link MethodInputResolver}'s for constants. Where a caller passes what it computes or
 * chooses by what it's given itself, it's interpreted with each of its own inputs.
 *
 * <p>
 * A constant is chosen where what decides it is: a caller translating what it's given into another name is
 * no place, the one giving it is. Where several values decide, it's the outermost caller choosing one of them, where all
 * is settled (D31).
 *
 * <p>
 * What's found for a method is shared by all that ask for it or for a method it calls. What it's made from grows
 * between rounds of interpreting: it's used for one. Thread-safe.
 */
final class ConstantInputResolver {

    /** In place of a constant that isn't known. */
    private static final Object UNKNOWN = new Object();

    /** For a call passing nothing its caller is given. */
    private static final Collection<List<Alt>> NO_MATTER_WHICH = List.of(List.of());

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
     * Parameters of a method asked about, one bit each.
     *
     * @param on the class of the object it's called on, {@code null} for any
     */
    private record Key(String method, long params, String on) {
    }

    /** What's known of a method's inputs. */
    private static final class Node {
        final Key key;
        Inputs inputs = new Inputs(null);
        /** Those this one's inputs are made into. */
        final Set<Node> readers = new LinkedHashSet<>();
        final Set<Limit> limits = EnumSet.noneOf(Limit.class);
        boolean queued;
        /** Whether a method it needs isn't interpreted yet, or one of those it's made from waits for one. */
        boolean waits;

        Node(Key key) {
            this.key = key;
        }
    }

    /** The different inputs of a method: per parameter asked about what it's given, {@code null} for the others. */
    private static final class Inputs {
        private final Map<List<Object>, List<Alt>> byValues = new LinkedHashMap<>();
        /** How many each place decided, outside the program if {@code null}. */
        private final Map<Site, Integer> ofPlace = new HashMap<>();
        /** Those known before, while they're made again. */
        private Inputs before;

        Inputs(Inputs before) {
            this.before = before;
            if (before != null) {
                // Must go on counting: made in another order each time, a name growing in a recursion would never end
                ofPlace.putAll(before.ofPlace);
            }
        }

        Collection<List<Alt>> all() {
            return byValues.values();
        }

        boolean has(int param, Object value) {
            return all().stream().anyMatch(in -> in.get(param) != null && value.equals(in.get(param).value()));
        }

        private static List<Object> values(List<Alt> in) {
            final Object[] values = new Object[in.size()];
            Arrays.setAll(values, p -> in.get(p) == null ? null : in.get(p).value());
            return Arrays.asList(values);
        }

        /**
         * Adds an input.
         *
         * @param most how many one caller may choose
         * @return how many it would be if they're more: it's added as one that isn't known; 0 otherwise
         */
        int add(List<Alt> in, int most) {
            final List<Object> values = values(in);
            if (!byValues.containsKey(values) && (before == null || !before.byValues.containsKey(values))) {
                final Set<Site> sites = new LinkedHashSet<>();
                deciding(in, -1L).forEach(p -> sites.add(p.site()));
                // Must be by caller, not for the method: a helper may have any number of callers, each choosing another
                // name. By those of one caller it ends, e.g. where a method calls itself with a longer name each time
                final int count = sites.stream().mapToInt(s -> ofPlace.getOrDefault(s, 0)).min().orElse(0) + 1;
                if (count > most) {
                    addUnknown(in);
                    return count;
                }
                sites.forEach(s -> ofPlace.merge(s, 1, Integer::sum));
            }
            merge(values, in);
            return 0;
        }

        /** Adds an input of which only is known where it's chosen. */
        void addUnknown(List<Alt> in) {
            final List<Alt> unknown = map(in, a -> {
                final Set<Place> places = new LinkedHashSet<>();
                a.places().forEach(p -> places.add(p.site() == null ? p : p.with(true, Gap.Kind.TOO_MANY)));
                return new Alt(UNKNOWN, places);
            });
            merge(values(unknown), unknown);
        }

        private void merge(List<Object> values, List<Alt> in) {
            byValues.merge(values, in, (a, b) -> {
                final Alt[] both = new Alt[a.size()];
                Arrays.setAll(both, p -> a.get(p) == null ? null : a.get(p).or(b.get(p)));
                return Arrays.asList(both);
            });
        }

        private static List<Alt> map(List<Alt> in, UnaryOperator<Alt> f) {
            final Alt[] to = new Alt[in.size()];
            Arrays.setAll(to, p -> in.get(p) == null ? null : f.apply(in.get(p)));
            return Arrays.asList(to);
        }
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
    ConstantInputResolver(Interpreted facts, Calls program, CallResolver objects, Function<String, List<Site>> sitesOf) {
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
            for (List<Alt> in : n.inputs.all()) {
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
        final Node n = ask(method, naming, null);
        final Set<Limit> limits = EnumSet.noneOf(Limit.class);
        limits.addAll(n.limits);
        final Gaps gaps = new Gaps();
        final Map<List<Object>, Hit> hits = new LinkedHashMap<>();
        boolean atCall = false;
        boolean all = true;
        for (List<Alt> in : n.inputs.all()) {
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
                orOther = v.completeness() != AVal.Completeness.EXACT || (v.params() & ~nulls(in)) != 0
                        || !v.stored().isEmpty();
            }
            all &= !orOther && !chosen.isEmpty();
            final Set<Place> deciding = deciding(in, -1L);
            for (Alt a : in) {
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
            for (List<Alt> in : n.inputs.all()) {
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
    private static long nulls(List<Alt> in) {
        long result = 0;
        for (int p = 0; p < in.size() && p < AVal.MAX_PARAMS; p++) {
            final Alt a = in.get(p);
            if (a != null && a.value() == UNKNOWN && !a.places().isEmpty()
                    && a.places().stream().allMatch(ConstantInputResolver::isNull)) {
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
        for (List<Alt> in : ask(method, naming, null).inputs.all()) {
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
        for (List<Alt> in : n.inputs.all()) {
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
    private static Set<Place> deciding(List<Alt> in, long params) {
        final Set<Place> all = new LinkedHashSet<>();
        for (int p = 0; p < in.size() && p < AVal.MAX_PARAMS; p++) {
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
    private CallSite given(String method, List<Alt> in, CallSite call, Set<Limit> limits) {
        final Object[] constants = new Object[in.size()];
        boolean any = false;
        for (int p = 0; p < constants.length; p++) {
            if (in.get(p) != null && in.get(p).value() != UNKNOWN) {
                constants[p] = in.get(p).value();
                any = true;
            }
        }
        final List<CallSite> calls = !any || call.index < 0 ? null
                : facts.callsGiven(method, MethodInput.ofConstants(Arrays.asList(constants)), limits);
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
        final Node asked = node(method, params, on);
        while (!queue.isEmpty()) {
            final Node n = queue.remove();
            n.queued = false;
            if (find(n)) {
                n.readers.forEach(this::queue);
            }
        }
        if (asked.waits) {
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

    private Node node(String method, long params, String on) {
        // a method of an unrelated class stores into another object than its own, e.g. a builder
        // into what it builds: which one its calls are on says nothing of the object read
        final String type = on != null && program.mayBeBoth(on, ownerOf(method)) ? on : null;
        return nodes.computeIfAbsent(new Key(method, params, type), k -> {
            final Node n = new Node(k);
            queue(n);
            return n;
        });
    }

    /** One that another is made from: made again when it grows. */
    private Node read(Node by, String method, long params, String on) {
        final Node n = node(method, params, on);
        n.readers.add(by);
        by.waits |= n.waits;
        by.limits.addAll(n.limits);
        return n;
    }

    /** Finds a method's inputs from what's known of its callers'; whether there's more than before. */
    private boolean find(Node n) {
        final boolean waited = n.waits;
        final int limited = n.limits.size();
        final Inputs found = new Inputs(n.inputs);
        // asked apart: whether these wait for a method says nothing of the question's other parts
        final boolean complete = facts.ask(() -> {
            fill(n, found);
            return true;
        }).isPresent();
        // not with |= of the question: filling in sets it, too
        n.waits |= !complete;
        final boolean grown = n.waits != waited || n.limits.size() != limited || !found.byValues.equals(n.inputs.byValues);
        found.before = null;
        n.inputs = found;
        return grown;
    }

    private void fill(Node n, Inputs found) {
        final String method = n.key.method();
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
                }
            }
        }
        final boolean byJdk = called && program.jdkMayCall(method);
        if (!called || byJdk) {
            // Must be for the JDK's calls, too: what's unknown in the method beside what it's given would be lost
            final Alt[] in = new Alt[parameters(method).size()];
            final Alt outside = new Alt(UNKNOWN, Set.of(new Place(null, List.of(), null, true,
                    byJdk ? null : Gap.Kind.UNKNOWN, Set.of(AVal.Unknown.of(AVal.Cause.NO_CALLERS, method, method, -1)))));
            for (int p = 0; p < in.length && p < AVal.MAX_PARAMS; p++) {
                in[p] = (n.key.params() & 1L << p) != 0 ? outside : null;
            }
            found.add(Arrays.asList(in), Integer.MAX_VALUE);
        }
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
    private void give(Node n, Site s, Inputs found) {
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
        // a constructor calling another, or a setter, is on the same object. A copy: a method may call itself
        final Collection<List<Alt>> outer = above == 0 ? NO_MATTER_WHICH
                : List.copyOf(read(n, caller, above, n.key.on() != null && onItself(s) ? n.key.on() : null).inputs.all());
        for (List<Alt> in : outer) {
            final CallSite now = decided ? given(caller, in, s.call(), n.limits)
                    : forObjects(s.call(), n.key.params(), n.limits);
            if (now == null) {
                // not called with these
                continue;
            }
            final Site then = now == s.call() ? s
                    : Callers.site(new Call(s.caller(), now, s.artifact(), ""), new ObjectCalls(objects));
            combine(n, s, then, in, found);
        }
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
    private void combine(Node n, Site s, Site then, List<Alt> in, Inputs found) {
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
            limited(n, count);
            found.addUnknown(Arrays.asList(any));
        }
        for (Alt[] so : each) {
            final int more = found.add(Arrays.asList(so), most);
            if (more != 0) {
                limited(n, more);
            }
        }
    }

    private void limited(Node n, long count) {
        facts.limits().reached(Limit.INPUTS_PER_CALLER, (int) count, n.key.method());
        n.limits.add(Limit.INPUTS_PER_CALLER);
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
    private Collection<Alt> passed(Node n, Site s, Site then, int p, List<Alt> in) {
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
            for (int k = 0; k < in.size() && k < AVal.MAX_PARAMS; k++) {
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
        for (int k = 0; k < in.size() && k < AVal.MAX_PARAMS; k++) {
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
        final Collection<List<Alt>> given = List.copyOf(read(n, stored.method(), 1L << p, stored.readOn()).inputs.all());
        // Any object may be kept there, e.g. a pair's, and it isn't known which one is read: what's put into the others has
        // nothing to do with this call, so only constants are taken, and the rest is one gap here
        final boolean anyObject = parameters(stored.method()).get(p).equals(ConstantDescs.CD_Object);
        boolean unknown = false;
        boolean known = false;
        for (List<Alt> in : given) {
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
