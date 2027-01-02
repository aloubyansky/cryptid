package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.Limit;
import io.github.aloubyansky.cryptid.program.Types;

/**
 * What's called on an object, and which objects a value may be, followed between methods.
 *
 * <p>
 * An object is abstract: it stands for all instances created at one site, as in points-to analysis: the {@code new} for a
 * constructor call, or the call for a method returning an object. Whoever asks says which calls it {@link Known knows}: these
 * are what's found, and their results are what it says, where another call's result is what the method it runs returns.
 *
 * <p>
 * Objects are followed
 *
 * <ul>
 * <li><b>into callees</b>: an object passed as argument {@code k} is the callee's parameter {@code k}, so the calls on that
 * parameter are calls on the object, e.g. {@code init} in a {@code configure(Cipher c)} helper;
 * <li><b>out to callers</b>: an object a method returns is the object its callers receive, e.g. {@code init} after {@code
 * Cipher c = create()};
 * <li><b>into the method a call's result comes from</b>: where it returns one of several objects, including a parameter
 * another method stored into a field it returns, e.g. a setter's, each is one of the {@link #objects} the value may be,
 * followed on its own, not all as one; not back into the method an object was returned from, whose other objects are other
 * objects.
 * </ul>
 *
 * <p>
 * What's reached in another method has the {@link CallChain} it was reached by, so that a parameter used there is the argument
 * of the caller the object came from, not of every caller, and a returned object goes back to that caller only. On an empty
 * chain, a returned object goes to all callers, but a parameter isn't resolved: each caller passing an object in is asked about
 * on its own, entering the method on its chain.
 *
 * <p>
 * Objects are followed as values are, whatever the packaging or dispatch: into each method a call may run, in any artifact, and
 * back to each call that may run a method. Where that leads to a known call, and a call on the way may run several methods,
 * those count that run on the objects callers give, if they say which; that's asked only then, as it takes long, and most
 * objects lead nowhere.
 *
 * <p>
 * A call already on the chain isn't entered again, so recursion ends. What a method does with an object is found once per
 * question, whatever the calls it came by: these multiply where calls may run several methods. Only who it's returned to
 * depends on them, and what's passed along, e.g. a cipher's mode: for that, the methods leading to a known call that takes a
 * parameter are visited again, after all others. Places are visited nearest first, {@link Limit#PLACES_PER_OBJECT} at most.
 *
 * <p>
 * Not thread-safe: one per artifact's detection, by one thread at a time.
 */
public final class ObjectCallResolver {

    /** The calls whoever asks knows, e.g. those of specified APIs. */
    public interface Known {
        /**
         * What a call is known to do, asked once for each call of a method reached.
         *
         * @param call the call
         * @param types the class table as the call's artifact sees it
         * @return what it does, or {@code null} if it isn't known
         */
        KnownCall of(Call call, Types types);
    }

    /**
     * What a known call does.
     *
     * @param creates whether the object it gives, or constructs, is known by it: it isn't followed further back
     * @param returnsReceiver whether it returns the object it's called on, e.g. a builder's setter
     */
    public record KnownCall(boolean creates, boolean returnsReceiver) {
    }

    /**
     * An object, by where the code creates it.
     *
     * @param method the method creating it
     * @param origin the id of the site creating it, within that method
     * @param chain the calls followed into the method: the same site reached by two calls of a helper creates two objects
     */
    public record CreatedObject(MethodResult method, int origin, CallChain chain) {
        /** Methods are compared by identity: comparing all they call would take long, and there's one of each. */
        @Override
        public boolean equals(Object o) {
            return o instanceof CreatedObject c && c.method == method && c.origin == origin && c.chain.equals(chain);
        }

        @Override
        public int hashCode() {
            return 31 * (31 * System.identityHashCode(method) + origin) + chain.hashCode();
        }
    }

    /**
     * A known call reached from an object.
     *
     * @param call the call
     * @param chain the calls followed into the method it's in
     */
    public record Reached(Call call, CallChain chain) {
    }

    /**
     * The known calls of an object.
     *
     * @param calls the calls, those of the method creating it in bytecode order, then those of other methods, each once, or on
     *        each chain if it takes a
     *        parameter of its method
     * @param limited whether it's followed no further, so that some may be missing
     */
    public record CallsOn(List<Reached> calls, boolean limited) {
    }

    /**
     * The objects a value may be.
     *
     * @param objects the objects
     * @param limited whether it's followed no further, so that some may be missing
     */
    public record Objects(List<CreatedObject> objects, boolean limited) {
    }

    /**
     * The objects a value refers to: those created in its method, and the method's parameters.
     *
     * @param origins ids of sites of the method creating the objects
     * @param params the method's parameters, as a bit set
     */
    private record Refs(Set<Integer> origins, long params) {
    }

    /** The known calls of an object in the method creating it, in bytecode order. */
    private static final class OnObject {
        /** Those creating it; none if it's created by code that isn't known, e.g. a helper method. */
        final List<Call> creating = new ArrayList<>(1);
        final List<Call> on = new ArrayList<>();
    }

    /** What a method does with objects, found once from its interpretation. */
    private static final class Method {
        final MethodResult result;
        final List<Call> calls;
        /** The known calls, in bytecode order. */
        final List<Call> known = new ArrayList<>();
        /** Origin -> the first call known to create that object. */
        final Map<Integer, Call> creations = new HashMap<>();
        final Map<Integer, OnObject> objects = new HashMap<>();
        /** Parameter index -> the known calls on it. */
        final Map<Integer, List<Call>> onParameters = new HashMap<>();
        /** The results of known calls returning their receiver -> the receiver's objects. */
        final Map<Integer, Refs> receivers = new HashMap<>();
        /** The results of other calls -> those calls. */
        final Map<Integer, Call> returning = new HashMap<>();

        Method(MethodResult result, ArtifactCoordinates artifact, String prefix) {
            this.result = result;
            this.calls = new ArrayList<>(result.calls().size());
            for (CallSite cs : result.calls()) {
                calls.add(new Call(result, cs, artifact, prefix));
            }
        }

        OnObject object(int origin) {
            return objects.computeIfAbsent(origin, k -> new OnObject());
        }

        /** The objects of origins and parameters, with results of calls returning their receiver replaced by it. */
        Refs expand(Set<Integer> origins, long params) {
            if (receivers.isEmpty() || Collections.disjoint(receivers.keySet(), origins)) {
                return new Refs(origins, params);
            }
            final Set<Integer> result = new TreeSet<>();
            long p = params;
            for (int o : origins) {
                final Refs r = receivers.get(o);
                if (r == null) {
                    result.add(o);
                } else {
                    result.addAll(r.origins());
                    p |= r.params();
                }
            }
            return new Refs(result, p);
        }
    }

    private final CallResolver program;
    private final Types types;
    private final ArtifactCoordinates artifact;
    private final String prefix;
    private final int mostPlaces;
    private final Known known;
    /** The methods asked about, in the order given. */
    private final List<Method> methods;
    /** The artifact's own methods, by {@code owner.name+descriptor}. */
    private final Map<String, Method> own = new HashMap<>();
    /** What calls may run, as far as their methods say. */
    private final Map<CallSite, List<Method>> targets = new IdentityHashMap<>();
    /** The same, by the objects callers give. */
    private final Map<CallSite, List<Method>> given = new IdentityHashMap<>();
    /** Whether methods return their objects and parameters. */
    private final Map<Place, Answer> returning = new HashMap<>();
    /** Whether the known calls on methods' objects and parameters depend on what the methods are given besides. */
    private final Map<Place, Answer> varying = new HashMap<>();
    /** All methods reached, by their interpretation. */
    private final Map<MethodResult, Method> reached = new IdentityHashMap<>();
    private final Map<Method, List<Call>> callers = new IdentityHashMap<>();
    /** Artifact path -> the class table as it sees it, made once: {@code Types} isn't thread-safe. */
    private final Map<String, Types> typesOf = new HashMap<>();
    /** Method -> the calls naming it in the methods asked about, found when first asked: few methods store parameters. */
    private final Map<String, List<Call>> callsTo = new HashMap<>();

    /**
     * Follows the objects of methods of an artifact.
     *
     * @param program gives other methods' interpretations, and the calls that may run a method
     * @param types the class table as the artifact sees it
     * @param artifact the artifact, or {@code null} if it has no coordinates
     * @param methods the methods asked about
     * @param known the calls to find
     */
    public ObjectCallResolver(CallResolver program, Types types, ArtifactCoordinates artifact, List<MethodResult> methods,
            Known known) {
        this.program = program;
        this.types = types;
        this.artifact = artifact;
        this.prefix = artifact == null ? "" : artifact.path() + "/";
        this.mostPlaces = program.limits().of(Limit.PLACES_PER_OBJECT);
        this.known = known;
        this.methods = new ArrayList<>(methods.size());
        for (MethodResult m : methods) {
            final Method method = read(new Method(m, artifact, prefix), types);
            this.methods.add(method);
            own.put(m.method(), method);
        }
    }

    /**
     * The known calls in the methods asked about.
     *
     * @return the calls, by method and then in bytecode order
     */
    public List<Call> calls() {
        final List<Call> result = new ArrayList<>();
        methods.forEach(m -> result.addAll(m.known));
        return result;
    }

    /**
     * The known calls creating an object, and those on it, wherever it's passed or returned to.
     *
     * @param object the object
     * @return the calls
     */
    public CallsOn callsOn(CreatedObject object) {
        final Method m = reached.get(object.method());
        final List<Reached> result = new ArrayList<>();
        if (m.receivers.containsKey(object.origin())) {
            // the object of a call standing for its receiver, e.g. generateKey's key: the calls
            // related to it are the receiver's
            for (Call c : m.known) {
                if (c.call().created() == object.origin()) {
                    result.add(new Reached(c, object.chain()));
                }
            }
            return new CallsOn(result, false);
        }
        final Set<CallSite> narrowed = Collections.newSetFromMap(new IdentityHashMap<>());
        Visit v = new Visit(m, object, narrowed);
        // Must come after: asked of each call on the way, it takes several times as long as all the rest
        while (!program.open() && v.narrow()) {
            v = new Visit(m, object, narrowed);
        }
        for (Call c : m.known) {
            if (v.local.contains(c.call())) {
                result.add(new Reached(c, object.chain()));
            }
        }
        for (Found f : v.remote.values()) {
            if (!v.local.contains(f.reached().call().call())) {
                result.add(f.reached());
            }
        }
        return new CallsOn(result, limited(v.limited, m));
    }

    /** Notes the limit where it's reached, unless what's interpreted next may change that. */
    private boolean limited(boolean reached, Method m) {
        if (reached && !program.open()) {
            program.limits().reached(Limit.PLACES_PER_OBJECT, mostPlaces + 1, m.result.method());
        }
        return reached;
    }

    /**
     * The first call known to create an object.
     *
     * @param object the object
     * @return the call, or {@code null} if no known call does
     */
    public Call creation(CreatedObject object) {
        return reached.get(object.method()).creations.get(object.origin());
    }

    /**
     * The objects a value may be, each by where it's created: followed out of the methods whose results they are and to the
     * arguments of the callers on the chain, up to the known calls creating them.
     *
     * @param at the call whose value it is, one of those found
     * @param value the value
     * @param chain the chain {@code at} was reached by
     * @return the objects a known call creates or is made on; none for one nothing is known of, e.g. a parameter of the method
     *         the chain starts in
     */
    public Objects objects(Call at, AVal value, CallChain chain) {
        final Set<CreatedObject> result = new LinkedHashSet<>();
        final Set<Visited> visited = new HashSet<>();
        final Method m = methodOf(at);
        resolve(m, value.createdSites(), value.params(), chain, result, visited);
        return new Objects(List.copyOf(result), limited(visited.size() >= mostPlaces, m));
    }

    private void resolve(Method m, Set<Integer> origins, long params, CallChain chain, Set<CreatedObject> result,
            Set<Visited> visited) {
        for (int o : new TreeSet<>(origins)) {
            if (visited.size() >= mostPlaces || !visited.add(new Visited(m, o, chain))) {
                continue;
            }
            if (m.creations.containsKey(o)) {
                // also of a call standing for its receiver, e.g. generateKey: the key, not the generator
                result.add(new CreatedObject(m.result, o, chain));
                continue;
            }
            final Refs receiver = m.receivers.get(o);
            if (receiver != null) {
                resolve(m, receiver.origins(), receiver.params(), chain, result, visited);
                continue;
            }
            final Call call = m.returning.get(o);
            final List<Method> callees = call == null || chain.contains(call.call()) ? List.of() : targets(call, true);
            for (Method callee : callees) {
                returned(callee, chain.enter(call), result, visited);
            }
            if (callees.isEmpty()) {
                // created by code that isn't known: known by the calls on it, here or in a helper it's passed to
                final CreatedObject object = new CreatedObject(m.result, o, chain);
                if (!callsOn(object).calls().isEmpty()) {
                    result.add(object);
                }
            }
        }
        if (chain.isRoot()) {
            return;
        }
        final Call x = chain.top();
        long p = params;
        while (p != 0) {
            final int k = Long.numberOfTrailingZeros(p);
            p &= p - 1;
            if (k < x.call().args().length) {
                argument(x, k, chain.leave(), result, visited);
            }
        }
    }

    /** What a method returns, also what another stored into a field it returns. */
    private void returned(Method m, CallChain chain, Set<CreatedObject> result, Set<Visited> visited) {
        final AVal returned = m.result.returned();
        resolve(m, returned.createdSites(), returned.params(), chain, result, visited);
        for (AVal.StoredParam stored : returned.stored()) {
            for (Call x : callsTo(stored.method())) {
                if (stored.index() < x.call().args().length) {
                    argument(x, stored.index(), CallChain.ROOT, result, visited);
                }
            }
        }
    }

    private void argument(Call x, int k, CallChain chain, Set<CreatedObject> result, Set<Visited> visited) {
        final AVal arg = x.call().args()[k];
        resolve(methodOf(x), arg.createdSites(), arg.params(), chain, result, visited);
    }

    /** The method a call is in. */
    private Method methodOf(Call call) {
        return methodOf(call.caller(), call.artifact(), call.prefix());
    }

    private Method methodOf(MethodResult result, ArtifactCoordinates in, String inPrefix) {
        if (in == null || inPrefix.equals(prefix) || in.equals(artifact)) {
            Method m = own.get(result.method());
            if (m == null) {
                m = read(new Method(result, artifact, prefix), types);
                own.put(result.method(), m);
            }
            return m;
        }
        final Method m = reached.get(result);
        return m != null ? m
                : read(new Method(result, in, inPrefix), typesOf.computeIfAbsent(in.path(), a -> Types.of(program.view(a))));
    }

    /** Finds what a method does with objects. */
    private Method read(Method m, Types seen) {
        reached.put(m.result, m);
        for (Call call : m.calls) {
            final CallSite cs = call.call();
            final int created = cs.created();
            final KnownCall does = known.of(call, seen);
            if (does == null) {
                // what a constructor makes is the new object: known by the calls on it, unless a known call makes it
                if (created >= 0 && !cs.name().equals("<init>")) {
                    m.returning.put(created, call);
                }
                continue;
            }
            m.known.add(call);
            // calls run in bytecode order, so the receiver's own receivers are known
            final Refs receiver = m.expand(cs.receiver().createdSites(), cs.receiver().params());
            if (created >= 0) {
                if (does.returnsReceiver()) {
                    m.receivers.put(created, receiver);
                }
                if (!m.receivers.containsKey(created)) {
                    m.object(created).creating.add(call);
                }
                if (does.creates()) {
                    m.creations.putIfAbsent(created, call);
                }
            }
            for (int origin : receiver.origins()) {
                // a constructor runs on the object its new allocated: that's its creation, not a call on it
                if (origin != created) {
                    m.object(origin).on.add(call);
                }
            }
            long params = receiver.params();
            while (params != 0) {
                final int p = Long.numberOfTrailingZeros(params);
                params &= params - 1;
                m.onParameters.computeIfAbsent(p, k -> new ArrayList<>()).add(call);
            }
        }
        return m;
    }

    /**
     * The methods a call may run, interpreted; those that aren't yet leave the question open.
     *
     * @param byCallers whether the objects callers give decide, where there are several
     */
    private List<Method> targets(Call call, boolean byCallers) {
        final List<Method> all = targets(targets, call, false);
        return byCallers && all.size() > 1 ? targets(given, call, true) : all;
    }

    private List<Method> targets(Map<CallSite, List<Method>> known, Call call, boolean byCallers) {
        final List<Method> before = known.get(call.call());
        if (before != null) {
            return before;
        }
        final List<Target> found = byCallers ? program.targetsGiven(call) : program.targets(call);
        final List<Method> result = new ArrayList<>(found.size());
        for (Target t : found) {
            result.add(methodOf(t.method(), t.artifact(), t.prefix()));
        }
        // Must not be kept while a method it may run isn't interpreted
        if (!program.open()) {
            known.put(call.call(), result);
        }
        return result;
    }

    /** The calls that may run a method, those of the artifact first. */
    private List<Call> callers(Method method) {
        final List<Call> before = callers.get(method);
        if (before != null) {
            return before;
        }
        final List<Call> found = new ArrayList<>();
        final List<Call> others = new ArrayList<>();
        for (Call c : program.callsReaching(method.result.method())) {
            (c.prefix().equals(prefix) ? found : others).add(c);
        }
        found.addAll(others);
        // Must not be kept while methods calling it may still be found
        if (!program.open()) {
            callers.put(method, found);
        }
        return found;
    }

    /** The calls to a method in the methods asked about, also where it isn't one of them, e.g. a setter. */
    private List<Call> callsTo(String method) {
        return callsTo.computeIfAbsent(method, k -> {
            final List<Call> result = new ArrayList<>();
            for (Method m : methods) {
                for (Call c : m.calls) {
                    if (is(c.call(), k)) {
                        result.add(c);
                    }
                }
            }
            return result;
        });
    }

    /**
     * Whether a call runs a method, {@code owner.name+descriptor}, by its receiver's class if that's known, or else names it,
     * or
     * the class it names inherits it. The call's signature is built only where the member is the method's.
     */
    private boolean is(CallSite cs, String method) {
        final int dot = method.length() - cs.name().length() - cs.descriptor().length() - 1;
        if (dot <= 0 || method.charAt(dot) != '.' || !method.startsWith(cs.name(), dot + 1)
                || !method.endsWith(cs.descriptor())) {
            return false;
        }
        final String runs = cs.runs(types);
        if (runs != null) {
            return runs.equals(method);
        }
        return dot == cs.owner().length() && method.startsWith(cs.owner())
                || !cs.name().equals("<init>") && method.equals(types.declared(cs.owner(), cs.name() + cs.descriptor()));
    }

    /** Whether a method's returned value is one object, followed without a choice. */
    private static boolean single(AVal returned) {
        // not also a parameter another method stored into a field, e.g. a setter's
        return Long.bitCount(returned.params()) + returned.createdSites().size() == 1 && returned.stored().isEmpty();
    }

    /** Whether a value may be an object or a parameter of its method, see {@link Place}. */
    private static boolean is(AVal value, int slot) {
        return slot >= 0 ? value.createdAt(slot) : (value.params() & 1L << -1 - slot) != 0;
    }

    /**
     * An object or parameter of a method.
     *
     * @param slot an origin, or {@code -1 - k} for parameter {@code k}
     */
    private record Place(Method method, int slot) {
    }

    /** A place, on a chain. */
    private record Visited(Method method, int slot, CallChain chain) {
    }

    /**
     * Whether something holds for a place.
     *
     * @param limited whether it isn't known, as the search was ended by the limit
     */
    private record Answer(boolean yes, boolean limited) {
    }

    /** A search from a place, through the methods it's passed to. */
    private interface Search {
        boolean of(Place place, Set<Place> seen);
    }

    /**
     * What a call is found as.
     *
     * @param chain the chain, {@code null} if what it's given doesn't depend on it
     */
    private record FoundAs(CallSite call, CallChain chain) {
    }

    /**
     * A method an object was returned from, to a caller that isn't on a chain.
     *
     * @param call the caller's call
     * @param before the one before, or {@code null}
     */
    private record ReturnedTo(Call call, Method from, ReturnedTo before) {
    }

    /** A call found, and the calls it came back by before its chain. */
    private record Found(Reached reached, ReturnedTo by) {
    }

    /**
     * A place to visit.
     *
     * @param away whether it was reached through a call
     */
    private record Step(Method method, int slot, CallChain chain, boolean away, ReturnedTo by) {
    }

    /** One question: the calls found, and what was visited. */
    private final class Visit {
        /** Calls that may run several methods, of which only those count the objects callers give run. */
        final Set<CallSite> narrowed;
        /** Calls in the method asked about, on the chain asked about. */
        final Set<CallSite> local = Collections.newSetFromMap(new IdentityHashMap<>());
        /** Calls found in other methods, or on other chains, in the order found. */
        final Map<FoundAs, Found> remote = new LinkedHashMap<>();
        final Deque<Step> todo = new ArrayDeque<>();
        /** Places visited before, to visit again for what's passed along on another chain. */
        final Deque<Step> again = new ArrayDeque<>();
        int repeated;
        final Set<Visited> visited = new HashSet<>();
        /** The places visited, on whatever chain first. */
        final Set<Place> places = new HashSet<>();
        /** Whether these are returned, as far as what's interpreted says: that doesn't change within a question. */
        final Map<Place, Answer> returned = new HashMap<>();
        final Map<Place, Answer> varies = new HashMap<>();
        /**
         * Calls whose result was reached coming out of the callee: their callee isn't entered
         * again from it, as the other objects it returns are other objects, e.g. one per branch.
         */
        final Set<CallSite> returnedThrough = Collections.newSetFromMap(new IdentityHashMap<>());
        boolean limited;

        Visit(Method m, CreatedObject object, Set<CallSite> narrowed) {
            this.narrowed = narrowed;
            object(m, Set.of(object.origin()), 0, object.chain(), false, null);
            for (Step s = todo.poll(); s != null; s = todo.poll()) {
                visit(s);
            }
            // Must come after: the chains multiply, and may reach the limit before what's found on none yet
            for (Step s = again.poll(); s != null; s = again.poll()) {
                visitAgain(s);
            }
        }

        /**
         * Narrows the calls on the way to those found, where they may run several methods.
         *
         * @return whether one runs fewer than visited, so that it's to be visited again
         */
        boolean narrow() {
            boolean fewer = false;
            for (Found f : remote.values()) {
                for (CallChain c = f.reached().chain(); !c.isRoot(); c = c.leave()) {
                    fewer |= narrow(c.top());
                }
                for (ReturnedTo r = f.by(); r != null; r = r.before()) {
                    fewer |= narrow(r.call());
                }
            }
            return fewer;
        }

        private boolean narrow(Call call) {
            final int all = targets(call, false).size();
            return all > 1 && narrowed.add(call.call()) && targets(call, true).size() < all;
        }

        private List<Method> run(Call call) {
            return targets(call, narrowed.contains(call.call()));
        }

        /**
         * The objects of a method, given by origins and parameters, as seen on a chain.
         *
         * @param away whether it was reached through a call
         */
        private void object(Method m, Set<Integer> of, long ofParams, CallChain chain, boolean away, ReturnedTo by) {
            final Refs refs = m.expand(of, ofParams);
            for (int o : new TreeSet<>(refs.origins())) {
                todo.add(new Step(m, o, chain, away, by));
            }
            long p = refs.params();
            while (p != 0) {
                argumentOf(Long.numberOfTrailingZeros(p), chain, by);
                p &= p - 1;
            }
        }

        private void visit(Step s) {
            final Method m = s.method();
            final int slot = s.slot();
            final CallChain chain = s.chain();
            if (!visited.add(new Visited(m, slot, chain))) {
                return;
            }
            final Place place = new Place(m, slot);
            if (places.contains(place)) {
                // Must not be visited again: the chains multiply with each call on the way that may run several methods
                if (ask(place, returned, returning, this::returns)) {
                    returnedBy(m, chain, s.by());
                }
                if (ask(place, varies, varying, this::varies)) {
                    again.add(s);
                }
                return;
            }
            if (places.size() >= mostPlaces) {
                limited = true;
                return;
            }
            places.add(place);
            addKnown(s);
            pass(s, todo);
            // returned to callers, also a parameter unchanged: they receive the same object
            if (is(m.result.returned(), slot)) {
                returnedBy(m, chain, s.by());
            }
            // the result of a callee: the object it returns, e.g. a key a helper creates
            final Call call = slot < 0 ? null : m.returning.get(slot);
            if (call != null && !chain.contains(call.call()) && !returnedThrough.contains(call.call())) {
                final List<Method> callees = run(call);
                if (callees.size() == 1 && single(callees.get(0).result.returned())) {
                    final AVal result = callees.get(0).result.returned();
                    object(callees.get(0), result.createdSites(), result.params(), chain.enter(call), true, s.by());
                }
            }
        }

        /** Visits a place only for the calls given something else on another chain. */
        private void visitAgain(Step s) {
            if (places.size() + repeated >= mostPlaces) {
                limited = true;
                again.clear();
                return;
            }
            repeated++;
            addKnown(s);
            final List<Step> passed = new ArrayList<>();
            pass(s, passed);
            for (Step to : passed) {
                if (ask(new Place(to.method(), to.slot()), varies, varying, this::varies)
                        && visited.add(new Visited(to.method(), to.slot(), to.chain()))) {
                    again.add(to);
                }
            }
        }

        private void addKnown(Step s) {
            final Method m = s.method();
            if (s.slot() < 0) {
                add(m.onParameters.getOrDefault(-1 - s.slot(), List.of()), s);
            } else if (m.objects.containsKey(s.slot())) {
                add(m.objects.get(s.slot()).creating, s);
                add(m.objects.get(s.slot()).on, s);
            }
        }

        /** Adds the parameters of the methods what's at a place is passed to. */
        private void pass(Step s, Collection<Step> to) {
            for (Call c : s.method().calls) {
                final AVal[] args = c.call().args();
                for (int k = 0; k < args.length; k++) {
                    if (is(args[k], s.slot()) && !s.chain().contains(c.call())) {
                        for (Method callee : run(c)) {
                            to.add(new Step(callee, -1 - k, s.chain().enter(c), true, s.by()));
                        }
                    }
                }
            }
        }

        /** The object a method returns, received by its caller on the chain, or by all callers. */
        private void returnedBy(Method m, CallChain chain, ReturnedTo by) {
            if (!chain.isRoot()) {
                received(chain.top(), chain.leave(), by);
                return;
            }
            for (Call x : callers(m)) {
                if (!narrowed.contains(x.call()) || targets(x, true).contains(m)) {
                    received(x, CallChain.ROOT, new ReturnedTo(x, m, by));
                }
            }
        }

        private void received(Call x, CallChain chain, ReturnedTo by) {
            final int created = x.call().created();
            if (created >= 0) {
                returnedThrough.add(x.call());
                object(methodOf(x), Set.of(created), 0, chain, true, by);
            }
        }

        /**
         * The argument a method's parameter is, from the caller on the chain. At the root there is
         * no caller to take it from: each caller passing an object is asked about on its own, entering
         * this method on its chain, and merging all callers' objects into one would lose
         * which caller passed which.
         */
        private void argumentOf(int p, CallChain chain, ReturnedTo by) {
            if (chain.isRoot()) {
                return;
            }
            final Call x = chain.top();
            if (p < x.call().args().length) {
                final AVal arg = x.call().args()[p];
                object(methodOf(x), arg.createdSites(), arg.params(), chain.leave(), true, by);
            }
        }

        private void add(List<Call> found, Step s) {
            for (Call c : found) {
                if (s.away()) {
                    remote.putIfAbsent(new FoundAs(c.call(), takesParameter(c.call(), s.slot()) ? s.chain() : null),
                            new Found(new Reached(c, s.chain()), s.by()));
                } else {
                    local.add(c.call());
                }
            }
        }

        /** What a search says of a place: the same for the whole question, and for all once what it needs is interpreted. */
        private boolean ask(Place place, Map<Place, Answer> answers, Map<Place, Answer> kept, Search search) {
            Answer a = answers.get(place);
            if (a == null) {
                a = kept.get(place);
                if (a == null) {
                    final Set<Place> seen = new HashSet<>();
                    final boolean yes = search.of(place, seen);
                    a = new Answer(yes, !yes && seen.size() >= mostPlaces);
                    if (!program.open()) {
                        kept.put(place, a);
                    }
                }
                answers.put(place, a);
            }
            limited |= a.limited();
            return a.yes();
        }

        /** Whether a known call on what's at a place takes another parameter, in its method or one it passes it to. */
        private boolean varies(Place place, Set<Place> seen) {
            final Method m = place.method();
            final int slot = place.slot();
            final List<Call> known = slot < 0 ? m.onParameters.getOrDefault(-1 - slot, List.of())
                    : m.objects.containsKey(slot) ? m.objects.get(slot).on : List.of();
            for (Call c : known) {
                if (takesParameter(c.call(), slot)) {
                    return true;
                }
            }
            if (seen.size() >= mostPlaces || !seen.add(place)) {
                return false;
            }
            for (Call c : m.calls) {
                final AVal[] args = c.call().args();
                for (int k = 0; k < args.length; k++) {
                    if (is(args[k], slot)) {
                        for (Method callee : targets(c, false)) {
                            if (varies(new Place(callee, -1 - k), seen)) {
                                return true;
                            }
                        }
                    }
                }
            }
            return false;
        }

        /** Whether a call is given a parameter of its method besides what's at a place. */
        private static boolean takesParameter(CallSite call, int slot) {
            final long own = slot < 0 ? 1L << -1 - slot : 0;
            for (AVal a : call.args()) {
                if ((a.params() & ~own) != 0) {
                    return true;
                }
            }
            return false;
        }

        /** Whether a method returns what's at a place, itself or through what it passes it to. */
        private boolean returns(Place place, Set<Place> seen) {
            final AVal result = place.method().result.returned();
            if (is(result, place.slot())) {
                return true;
            }
            // Must be limited, too: an object that gets everywhere is searched for everywhere
            if (seen.size() >= mostPlaces || !seen.add(place)) {
                return false;
            }
            for (Call c : place.method().calls) {
                if (c.call().created() < 0 || !result.createdAt(c.call().created())) {
                    continue;
                }
                final AVal[] args = c.call().args();
                for (int k = 0; k < args.length; k++) {
                    if (is(args[k], place.slot())) {
                        for (Method callee : targets(c, false)) {
                            if (returns(new Place(callee, -1 - k), seen)) {
                                return true;
                            }
                        }
                    }
                }
            }
            return false;
        }
    }
}
