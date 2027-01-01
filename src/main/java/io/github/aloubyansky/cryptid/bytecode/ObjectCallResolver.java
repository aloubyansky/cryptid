package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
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
 * Objects are followed as far as they go, with no limit on the number of calls: a call already on the chain isn't entered
 * again, so recursion ends. A method's callers are the calls that may run it, in any artifact, but objects are followed into
 * methods of one artifact only, those given as followed, and only into the one a call names or runs by its receiver's class.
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
        /** Whether it's in the artifact objects are followed within. */
        final boolean own;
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
        /** The results of other calls, of methods objects are followed into -> those calls. */
        final Map<Integer, Call> returning = new HashMap<>();

        Method(MethodResult result, boolean own, ArtifactCoordinates artifact, String prefix) {
            this.result = result;
            this.own = own;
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
    private final Set<String> followed;
    private final Known known;
    /** The methods asked about, in the order given. */
    private final List<Method> methods;
    /** The artifact's own methods, by {@code owner.name+descriptor}. */
    private final Map<String, Method> own = new HashMap<>();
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
     * @param followed the artifact's methods objects are followed through, {@code owner.name+descriptor}: those asked about
     *        and those their values depend on
     * @param known the calls to find
     */
    public ObjectCallResolver(CallResolver program, Types types, ArtifactCoordinates artifact, List<MethodResult> methods,
            Set<String> followed, Known known) {
        this.program = program;
        this.types = types;
        this.artifact = artifact;
        this.prefix = artifact == null ? "" : artifact.path() + "/";
        this.followed = followed;
        this.known = known;
        this.methods = new ArrayList<>(methods.size());
        for (MethodResult m : methods) {
            final Method method = read(new Method(m, true, artifact, prefix), types);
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
     * @return the calls, each once: those of the method creating it in bytecode order, then those of other methods
     */
    public List<Reached> callsOn(CreatedObject object) {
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
            return result;
        }
        final Visit v = new Visit();
        v.object(m, Set.of(object.origin()), 0, object.chain(), false);
        for (Call c : m.known) {
            if (v.local.contains(c.call())) {
                result.add(new Reached(c, object.chain()));
            }
        }
        v.remote.forEach((site, r) -> {
            if (!v.local.contains(site)) {
                result.add(r);
            }
        });
        return result;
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
    public List<CreatedObject> objects(Call at, AVal value, CallChain chain) {
        final Set<CreatedObject> result = new LinkedHashSet<>();
        resolve(methodOf(at), value.createdSites(), value.params(), chain, result, new HashSet<>());
        return List.copyOf(result);
    }

    private void resolve(Method m, Set<Integer> origins, long params, CallChain chain, Set<CreatedObject> result,
            Set<Visited> visited) {
        for (int o : new TreeSet<>(origins)) {
            if (!visited.add(new Visited(m, o, chain))) {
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
            if (call != null && !chain.contains(call.call())) {
                final Method callee = target(m, call);
                if (callee != null) {
                    returned(callee, chain.enter(call), result, visited);
                }
            } else {
                // created by code that isn't known: known by the calls on it, here or in a helper it's passed to
                final CreatedObject object = new CreatedObject(m.result, o, chain);
                if (!callsOn(object).isEmpty()) {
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
        if (call.artifact() == null || call.prefix().equals(prefix) || call.artifact().equals(artifact)) {
            final Method m = own.get(call.caller().method());
            return m != null ? m : ownMethod(call.caller());
        }
        final Method m = reached.get(call.caller());
        return m != null ? m
                : read(new Method(call.caller(), false, call.artifact(), call.prefix()),
                        typesOf.computeIfAbsent(call.artifact().path(), a -> Types.of(program.view(a))));
    }

    private Method ownMethod(MethodResult result) {
        final Method m = read(new Method(result, true, artifact, prefix), types);
        own.put(result.method(), m);
        return m;
    }

    /** Finds what a method does with objects. */
    private Method read(Method m, Types seen) {
        reached.put(m.result, m);
        for (Call call : m.calls) {
            final CallSite cs = call.call();
            final int created = cs.created();
            final KnownCall does = known.of(call, seen);
            if (does == null) {
                if (created >= 0 && targetOf(m, cs) != null) {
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

    /** The method a call runs, if objects are followed into it: {@code owner.name+descriptor}, or {@code null}. */
    private String targetOf(Method caller, CallSite call) {
        if (!caller.own) {
            return null;
        }
        final String member = call.name() + call.descriptor();
        String runs = call.runs(types);
        if (runs == null && !call.name().equals("<init>")) {
            runs = types.declared(call.owner(), member);
        }
        if (runs == null) {
            runs = call.owner() + "." + member;
        }
        return followed.contains(runs) ? runs : null;
    }

    /** The same, {@code null} also while it isn't interpreted. */
    private Method target(Method caller, Call call) {
        final String runs = targetOf(caller, call.call());
        if (runs == null) {
            return null;
        }
        final Method m = own.get(runs);
        if (m != null) {
            return m;
        }
        final MethodResult result = program.method(artifact == null ? "" : artifact.path(), runs);
        return result == null ? null : ownMethod(result);
    }

    /** The calls that may run a method: those of its artifact first, for one of the artifact's own only calls of it exactly. */
    private List<Call> callers(Method method) {
        final List<Call> before = callers.get(method);
        if (before != null) {
            return before;
        }
        final List<Call> found = new ArrayList<>();
        final List<Call> others = new ArrayList<>();
        final String name = method.result.method();
        for (Call c : program.callsReaching(name)) {
            if (!c.prefix().equals(prefix)) {
                others.add(c);
            } else if (!method.own
                    || followed.contains(c.caller().method()) && name.equals(targetOf(methodOf(c), c.call()))) {
                found.add(c);
            }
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

    /**
     * A visited object or parameter of a method, on a chain.
     *
     * @param slot an origin, or {@code -1 - k} for parameter {@code k}
     */
    private record Visited(Method method, int slot, CallChain chain) {
    }

    /** One question: the calls found, and what was visited. */
    private final class Visit {
        /** Calls in the method asked about, on the chain asked about. */
        final Set<CallSite> local = Collections.newSetFromMap(new IdentityHashMap<>());
        /** Calls found in other methods, or on other chains, in the order found. */
        final Map<CallSite, Reached> remote = new LinkedHashMap<>();
        final Set<Visited> visited = new HashSet<>();
        /**
         * Calls whose result was reached coming out of the callee: their callee isn't entered
         * again from it, as the other objects it returns are other objects, e.g. one per branch.
         */
        final Set<CallSite> returnedThrough = Collections.newSetFromMap(new IdentityHashMap<>());

        /**
         * The objects of a method, given by origins and parameters, as seen on a chain.
         *
         * @param away whether it was reached through a call
         */
        void object(Method m, Set<Integer> of, long ofParams, CallChain chain, boolean away) {
            final Refs refs = m.expand(of, ofParams);
            for (int o : new TreeSet<>(refs.origins())) {
                if (!visited.add(new Visited(m, o, chain))) {
                    continue;
                }
                final OnObject calls = m.objects.get(o);
                if (calls != null) {
                    add(calls.creating, chain, away);
                    add(calls.on, chain, away);
                }
                // passed to callees
                for (Call c : m.calls) {
                    final AVal[] args = c.call().args();
                    for (int k = 0; k < args.length; k++) {
                        if (args[k].createdAt(o)) {
                            passed(m, c, k, chain);
                        }
                    }
                }
                // returned to callers
                if (m.result.returned().createdAt(o)) {
                    returnedBy(m, chain);
                }
                // the result of a callee: the object it returns, e.g. a key a helper creates
                final Call call = m.returning.get(o);
                if (call != null && !chain.contains(call.call()) && !returnedThrough.contains(call.call())) {
                    final Method callee = target(m, call);
                    if (callee != null && single(callee.result.returned())) {
                        final AVal returned = callee.result.returned();
                        object(callee, returned.createdSites(), returned.params(), chain.enter(call), true);
                    }
                }
            }
            long p = refs.params();
            while (p != 0) {
                final int k = Long.numberOfTrailingZeros(p);
                p &= p - 1;
                argumentOf(k, chain);
            }
        }

        /** An argument of a call, seen in the method it runs, if objects are followed there. */
        private void passed(Method m, Call call, int arg, CallChain chain) {
            final Method callee = chain.contains(call.call()) ? null : target(m, call);
            if (callee != null) {
                parameter(callee, arg, chain.enter(call));
            }
        }

        /** A method's parameter, as seen on a chain ending with the call into it. */
        private void parameter(Method m, int k, CallChain chain) {
            if (!visited.add(new Visited(m, -1 - k, chain))) {
                return;
            }
            add(m.onParameters.getOrDefault(k, List.of()), chain, true);
            // passed on to further callees
            for (Call c : m.calls) {
                final AVal[] args = c.call().args();
                for (int j = 0; j < args.length; j++) {
                    if ((args[j].params() & (1L << k)) != 0) {
                        passed(m, c, j, chain);
                    }
                }
            }
            // returned unchanged: the caller receives the same object
            if ((m.result.returned().params() & (1L << k)) != 0) {
                returnedBy(m, chain);
            }
        }

        /** The object a method returns, received by its caller on the chain, or by all callers. */
        private void returnedBy(Method m, CallChain chain) {
            if (!chain.isRoot()) {
                received(chain.top(), chain.leave());
                return;
            }
            for (Call x : callers(m)) {
                received(x, CallChain.ROOT);
            }
        }

        private void received(Call x, CallChain chain) {
            final int created = x.call().created();
            if (created >= 0) {
                returnedThrough.add(x.call());
                object(methodOf(x), Set.of(created), 0, chain, true);
            }
        }

        /**
         * The argument a method's parameter is, from the caller on the chain. At the root there is
         * no caller to take it from: each caller passing an object is asked about on its own, entering
         * this method on its chain, and merging all callers' objects into one would lose
         * which caller passed which.
         */
        private void argumentOf(int p, CallChain chain) {
            if (chain.isRoot()) {
                return;
            }
            final Call x = chain.top();
            if (p < x.call().args().length) {
                final AVal arg = x.call().args()[p];
                object(methodOf(x), arg.createdSites(), arg.params(), chain.leave(), true);
            }
        }

        private void add(Collection<Call> found, CallChain chain, boolean away) {
            for (Call c : found) {
                if (away) {
                    remote.putIfAbsent(c.call(), new Reached(c, chain));
                } else {
                    local.add(c.call());
                }
            }
        }
    }
}
