package io.github.aloubyansky.cryptid.detection;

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
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.BiPredicate;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.bytecode.AVal;
import io.github.aloubyansky.cryptid.bytecode.Analyzer;
import io.github.aloubyansky.cryptid.bytecode.CallSite;
import io.github.aloubyansky.cryptid.bytecode.MethodSource;
import io.github.aloubyansky.cryptid.detection.MethodSummary.Refs;
import io.github.aloubyansky.cryptid.program.Types;
import io.github.aloubyansky.cryptid.spec.CryptoApiMatcher;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.ApiSpec;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.ObjectKind;

/**
 * The crypto objects of a set of methods, typically a JAR's, and the calls to specified crypto
 * APIs that create them or are invoked on them, including across methods: the facts detection
 * works from.
 *
 * <p>
 * An object is abstract: it stands for all instances created at one site, as in points-to
 * analysis. Its origin is the id of that site in {@link AVal#createdSites()}: the {@code new} for a
 * constructor call, or the call for a method returning an object, e.g. {@code
 * Cipher.getInstance}. A call creates the object of its own site, and is an event of every other
 * object its receiver may be; a constructor, which runs on the object its {@code new} allocated,
 * is that object's creation only.
 *
 * <p>
 * Objects are followed across the methods of the index:
 *
 * <ul>
 * <li><b>into callees</b>: an object passed as argument {@code k} to one of the methods is that
 * method's parameter {@code k}, so the calls on that parameter are events of the object,
 * e.g. {@code init} in a {@code configure(Cipher c)} helper;
 * <li><b>out to callers</b>: an object a method returns is the object its callers receive, so
 * their calls on it are events of the object, e.g. {@code init} after {@code Cipher c =
 *       create()};
 * <li><b>into the method a call's result comes from</b>: the result of a call to one of the
 * methods, matching no spec, is the object the method returns, where it returns one, e.g.
 * the key in {@code init(mode, key())}; where it returns one of several, including a
 * parameter another method stored into a field it returns, e.g. a setter's, they're its
 * {@link #alternatives}, followed one at a time as chosen, not all as one; not back into the
 * method an object was returned from, whose other objects are other objects.
 * </ul>
 *
 * <p>
 * Calls reached in another method carry the {@link CallChain} of call sites followed into callees,
 * so that a parameter used there resolves to the argument of the caller the object came from,
 * not of every caller, and a returned object goes back to that caller only. Where the path is
 * empty (the method of the call being resolved), a returned object goes to all callers in the
 * index, but a parameter isn't resolved: each caller passing an object in is a finding of its own,
 * entering the method on its path. Methods, their callees and callers come from a {@link
 * MethodSource}, by id, and the facts of each from its {@link MethodSummary}, made once: the
 * source's own methods' up front, others' when first reached.
 *
 * <p>
 * Objects are followed as far as they go, with no limit on the number of calls: a call site
 * already on the path isn't entered again, so recursion ends, and the paths, made of distinct call
 * sites, are finite.
 */
public final class CryptoCallIndex {

    /**
     * A call to a specified crypto API.
     *
     * @param site the call site
     * @param spec the API's spec
     * @param method the id of the method the call is in, in the index's {@link MethodSource}: the
     *        artifact its occurrence is in
     */
    public record CryptoApiCall(CallSite site, ApiSpec spec, int method) {
    }

    /**
     * A site creating crypto objects, or giving ones created elsewhere, with the calls on them in its
     * method.
     *
     * @param method the id of the method creating it
     * @param origin the id of the site creating it, within that method
     * @param creations the calls to specified APIs creating it, in bytecode order; empty if it's
     *        created by code without a spec, e.g. a helper method
     * @param events the calls to specified APIs invoked on it in that method, in bytecode order
     */
    public record CreationSite(int method, int origin, List<CryptoApiCall> creations, List<CryptoApiCall> events) {
    }

    /**
     * A call reached from an object, with the chain it was reached by.
     *
     * @param call the call
     * @param path the call sites followed into callees to reach it
     */
    public record Reached(CryptoApiCall call, CallChain path) {
    }

    private final MethodSource source;
    private final CryptoApiMatcher matcher;
    /** The calls of the source's own methods, by method and then in bytecode order. */
    private final List<CryptoApiCall> calls = new ArrayList<>();
    /** The objects of the source's own methods, by method and then by origin. */
    private final List<CreationSite> objects = new ArrayList<>();
    /** method id -> its summary, made when first needed; absent for a method the source can't read */
    private final Map<Integer, MethodSummary> summaries = new HashMap<>();
    /** The method each call site of a summarized method is in. */
    private final Map<CallSite, Integer> methodOf = new IdentityHashMap<>();
    /** A call's position among the calls summarized, for returning calls of a method in bytecode order. */
    private final Map<CryptoApiCall, Integer> positions = new IdentityHashMap<>();

    private CryptoCallIndex(MethodSource source, CryptoApiMatcher matcher) {
        this.source = source;
        this.matcher = matcher;
        for (int m : source.methods()) {
            final MethodSummary s = summary(m);
            if (s != null) {
                calls.addAll(s.calls());
                objects.addAll(s.objects().values());
            }
        }
    }

    /** A method's summary, made when first asked for; {@code null} for no method or one the source can't read. */
    private MethodSummary summary(int method) {
        if (method < 0) {
            return null;
        }
        MethodSummary s = summaries.get(method);
        if (s == null && !summaries.containsKey(method)) {
            s = MethodSummary.of(method, source, matcher);
            summaries.put(method, s);
            if (s != null) {
                for (CallSite cs : s.result().calls()) {
                    methodOf.put(cs, method);
                }
                for (CryptoApiCall c : s.calls()) {
                    positions.put(c, positions.size());
                }
            }
        }
        return s;
    }

    /** The id of the method a call site of a summarized method is in, or {@code -1}. */
    private int methodOf(CallSite cs) {
        final Integer m = methodOf.get(cs);
        return m == null ? -1 : m;
    }

    /**
     * Builds the index of one method.
     *
     * @param method the method's call sites
     * @param matcher the spec matcher
     * @param types the class hierarchy, for specs matching subtypes
     * @return the index
     */
    public static CryptoCallIndex of(Analyzer.MethodResult method, CryptoApiMatcher matcher, Types types) {
        return of(List.of(method), matcher, types);
    }

    /**
     * Builds the index of methods, following objects between them.
     *
     * @param methods the methods, e.g. a JAR's
     * @param matcher the spec matcher
     * @param types the class hierarchy, for specs matching subtypes
     * @return the index
     */
    public static CryptoCallIndex of(List<Analyzer.MethodResult> methods, CryptoApiMatcher matcher, Types types) {
        return of(MethodSource.of(methods, types), matcher);
    }

    /**
     * Builds the index of a source's methods, following objects between them and into the other
     * methods the source has.
     *
     * @param source the methods
     * @param matcher the spec matcher
     * @return the index
     */
    public static CryptoCallIndex of(MethodSource source, CryptoApiMatcher matcher) {
        return new CryptoCallIndex(source, matcher);
    }

    /**
     * The artifact a call is in.
     *
     * @param call the call
     * @return the artifact, or {@code null} where it's the one the source was made for
     */
    public ArtifactCoordinates artifact(CryptoApiCall call) {
        return source.artifact(call.method());
    }

    /**
     * All calls to specified APIs in the source's own methods.
     *
     * @return the calls, by method and then in bytecode order; a call matching several specs once
     *         per spec
     */
    public List<CryptoApiCall> calls() {
        return Collections.unmodifiableList(calls);
    }

    /**
     * The calls that report findings on their own.
     *
     * @return the calls to root APIs, by method and then in bytecode order
     */
    public List<CryptoApiCall> roots() {
        return calls.stream().filter(c -> c.spec().root()).toList();
    }

    /**
     * The objects created by, or acted on by, calls to specified APIs in the source's own methods.
     *
     * @return the objects, by method and then by origin
     */
    public Collection<CreationSite> objects() {
        return Collections.unmodifiableList(objects);
    }

    /**
     * Returns an object of a call's method.
     *
     * @param at a call in the method creating it
     * @param origin the id of the site creating it
     * @return the object, or empty if no call to a specified API in that method creates it or
     *         acts on it
     */
    public Optional<CreationSite> object(CallSite at, int origin) {
        final MethodSummary s = summary(methodOf(at));
        return s == null ? Optional.empty() : Optional.ofNullable(s.objects().get(origin));
    }

    /**
     * Returns the call into a call's method from a caller at a line, where there's one.
     *
     * @param in a call in the called method
     * @param caller the calling method, {@code owner.name+descriptor}
     * @param line the call's line
     * @param artifact the caller's artifact, or {@code null} for the one the source was made for:
     *        artifacts may have copies of the same class, e.g. a client bundling a library
     * @return the call, or empty if the index has none or several calls there
     */
    public Optional<CallSite> call(CallSite in, String caller, int line, ArtifactCoordinates artifact) {
        final int callee = methodOf(in);
        if (callee < 0) {
            return Optional.empty();
        }
        MethodSource.Caller found = null;
        for (MethodSource.Caller c : source.callers(callee)) {
            final CallSite cs = c.site();
            if (cs.line() == line && cs.method().equals(caller) && Objects.equals(source.artifact(c.method()), artifact)) {
                if (found != null) {
                    return Optional.empty();
                }
                found = c;
            }
        }
        if (found == null) {
            return Optional.empty();
        }
        // the caller's method summarized, so that the walk knows the method of the call site
        summary(found.method());
        return Optional.of(found.site());
    }

    /** A call on the way from a caller down to a method, with those after it. */
    private record Step(CallSite call, ArtifactCoordinates artifact, Step next) {
    }

    /**
     * The calls leading from a caller to a call's method, through the methods passing on what the
     * caller passes: the shortest way, where there are several.
     *
     * @param in a call in the called method
     * @param from whether a call is the caller's, given with its artifact, {@code null} for the one the
     *        source was made for
     * @return the chain, entering the caller's call first, or empty if no such calls lead there, e.g.
     *         where the caller's value is kept in a field on the way
     */
    Optional<CallChain> chain(CallSite in, BiPredicate<CallSite, ArtifactCoordinates> from) {
        final int callee = methodOf(in);
        if (callee < 0) {
            return Optional.empty();
        }
        final Set<Integer> seen = new HashSet<>();
        seen.add(callee);
        final Map<Integer, Step> level = new LinkedHashMap<>();
        level.put(callee, null);
        while (!level.isEmpty()) {
            final Map<Integer, Step> up = new LinkedHashMap<>();
            for (Map.Entry<Integer, Step> e : level.entrySet()) {
                for (MethodSource.Caller c : source.callers(e.getKey())) {
                    final Step step = new Step(c.site(), source.artifact(c.method()), e.getValue());
                    if (from.test(c.site(), source.artifact(c.method()))) {
                        // the caller's method summarized, so that the walk knows the method of the call site
                        summary(c.method());
                        CallChain chain = CallChain.ROOT;
                        for (Step s = step; s != null; s = s.next()) {
                            chain = chain.enter(s.call());
                        }
                        return Optional.of(chain);
                    }
                    if (!up.containsKey(c.method()) && !seen.contains(c.method()) && passesOn(c.site())
                            && summary(c.method()) != null) {
                        up.put(c.method(), step);
                    }
                }
            }
            seen.addAll(up.keySet());
            level.clear();
            level.putAll(up);
        }
        return chainThroughOthers(in, callee, from);
    }

    /**
     * {@link #chain}, where a method on the way isn't one of the source's, e.g. a constructor only
     * passing the name on. An object isn't followed into such a method, so the chain starts at the
     * call in it: without one, the object would be followed to all callers.
     */
    private Optional<CallChain> chainThroughOthers(CallSite in, int callee, BiPredicate<CallSite, ArtifactCoordinates> from) {
        final Set<String> seen = new HashSet<>();
        seen.add(in.method());
        Map<String, Step> level = new LinkedHashMap<>();
        level.put(in.method(), null);
        while (!level.isEmpty()) {
            final Map<String, Step> up = new LinkedHashMap<>();
            for (Map.Entry<String, Step> e : level.entrySet()) {
                for (MethodSource.Reaching c : source.reaching(e.getKey())) {
                    final Step step = new Step(c.site(), c.artifact(), e.getValue());
                    if (from.test(c.site(), c.artifact())) {
                        return Optional.of(known(step, callee));
                    }
                    if (passesOn(c.site()) && seen.add(c.site().method())) {
                        up.put(c.site().method(), step);
                    }
                }
            }
            level = up;
        }
        return Optional.empty();
    }

    /** The chain of calls down to a method, from the first on the way up in a method the source doesn't have. */
    private CallChain known(Step first, int callee) {
        final Deque<Step> up = new ArrayDeque<>();
        for (Step s = first; s != null; s = s.next()) {
            up.push(s);
        }
        final Deque<CallSite> chain = new ArrayDeque<>(up.size());
        int method = callee;
        for (Step s : up) {
            final MethodSource.Caller own = own(s, method);
            if (own == null) {
                chain.push(s.call());
                break;
            }
            summary(own.method());
            chain.push(own.site());
            method = own.method();
        }
        CallChain result = CallChain.ROOT;
        for (CallSite call : chain) {
            result = result.enter(call);
        }
        return result;
    }

    /** The source's own interpretation of a call to a method, or {@code null} if it doesn't have the method the call is in. */
    private MethodSource.Caller own(Step s, int callee) {
        final CallSite call = s.call();
        for (MethodSource.Caller c : source.callers(callee)) {
            if (c.site().index() == call.index() && c.site().method().equals(call.method())
                    && Objects.equals(source.artifact(c.method()), s.artifact())) {
                return c;
            }
        }
        // through a supertype, which the callers in the source's artifact aren't found by
        final int id = s.artifact() == null ? source.id(call.method()) : -1;
        if (id >= 0) {
            for (CallSite cs : source.result(id).calls()) {
                if (cs.index() == call.index()) {
                    return new MethodSource.Caller(id, cs);
                }
            }
        }
        return null;
    }

    /** Whether a call passes a parameter of the method it's in. */
    private static boolean passesOn(CallSite call) {
        for (AVal arg : call.args()) {
            if (arg.params() != 0) {
                return true;
            }
        }
        return false;
    }

    /**
     * Returns the calls of the objects a value of a call may be: the calls creating them and their
     * events, in the call's method and, following the objects, in other methods.
     *
     * @param at the call whose value it is, giving the method the value belongs to
     * @param value the value: its origins are objects of that method, its parameters those of the
     *        method
     * @param path the chain {@code at} was reached by
     * @return the calls, each once: those of the call's method in bytecode order, then those of
     *         other methods
     */
    public List<Reached> related(CallSite at, AVal value, CallChain path) {
        return related(at, value.createdSites(), value.params(), path);
    }

    /**
     * One of several objects a call's result may be, inside the method of the index returning it:
     * followed only when chosen, as one finding per object, instead of all as one.
     */
    public sealed interface Alternative {

        /**
         * The call whose result it is.
         *
         * @return the call into the method returning the object
         */
        CallSite call();
    }

    /**
     * An object the method creates.
     *
     * @param call the call whose result it is
     * @param origin the id of the site creating it, within the method
     */
    public record Created(CallSite call, int origin) implements Alternative {
    }

    /**
     * A parameter the method returns unchanged: the call's argument.
     *
     * @param call the call whose result it is
     * @param param the parameter index
     */
    public record Passed(CallSite call, int param) implements Alternative {
    }

    /**
     * A parameter another method stored into the field the method returns, e.g. a setter's: what a
     * call to the storing method passes.
     *
     * @param call the call whose result it is
     * @param storing a call to the storing method
     * @param param the stored parameter's index
     */
    public record Stored(CallSite call, CallSite storing, int param) implements Alternative {
    }

    /**
     * Returns the objects a value may be inside the method it's the result of, where it's a
     * call's result whose method returns one of several: a getter's own key or a setter's, a key
     * chosen in a {@code switch}.
     *
     * @param at the call whose value it is
     * @param value the value
     * @return the alternatives; empty if the value isn't one call's result, the method returns one
     *         object, which is followed without a choice, or a stored parameter has no call storing it
     *         in the index, where the object may be one the index doesn't see
     */
    public List<Alternative> alternatives(CallSite at, AVal value) {
        if (value.createdSites().size() != 1 || value.params() != 0) {
            return List.of();
        }
        final int method = methodOf(at);
        final MethodSummary s = summary(method);
        final CallSite call = s == null ? null : s.returning().get(value.createdSites().iterator().next());
        if (call == null) {
            return List.of();
        }
        final AVal returned = source.result(source.target(method, call)).returned();
        if (single(returned)) {
            return List.of();
        }
        final List<Alternative> result = new ArrayList<>();
        for (int o : returned.createdSites()) {
            result.add(new Created(call, o));
        }
        long params = returned.params();
        while (params != 0) {
            result.add(new Passed(call, Long.numberOfTrailingZeros(params)));
            params &= params - 1;
        }
        for (AVal.StoredParam sp : returned.stored()) {
            boolean stored = false;
            for (CallSite x : callsTo(sp.method())) {
                if (sp.index() < x.args().length) {
                    result.add(new Stored(call, x, sp.index()));
                    stored = true;
                }
            }
            if (!stored) {
                return List.of();
            }
        }
        return result;
    }

    /**
     * Returns the calls of the objects a value may be, as {@link #related(CallSite, AVal, CallChain)}
     * does, with its call's result the alternative chosen.
     *
     * @param at the call whose value it is
     * @param value the value
     * @param path the chain {@code at} was reached by
     * @param chosen one of the value's {@link #alternatives}
     * @return the calls, as for {@link #related(CallSite, AVal, CallChain)}
     */
    public List<Reached> related(CallSite at, AVal value, CallChain path, Alternative chosen) {
        return related(at, value.createdSites(), value.params(), path, chosen);
    }

    /** method -> the calls to it in the index's methods, also where it isn't one of them, e.g. a setter */
    private final Map<String, List<CallSite>> callsTo = new HashMap<>();

    /** The calls to a method in the index's methods, found when first asked: few methods store parameters. */
    private List<CallSite> callsTo(String method) {
        return callsTo.computeIfAbsent(method, k -> {
            final List<CallSite> result = new ArrayList<>();
            for (int id : source.methods()) {
                final Analyzer.MethodResult m = source.result(id);
                if (m == null) {
                    continue;
                }
                for (CallSite cs : m.calls()) {
                    if (is(cs, k)) {
                        result.add(cs);
                    }
                }
            }
            return result;
        });
    }

    /** Whether a call invokes a method, {@code owner.name+descriptor}, without building the call's signature. */
    private static boolean is(CallSite cs, String method) {
        final int dot = cs.owner().length();
        return method.length() == dot + 1 + cs.name().length() + cs.descriptor().length() && method.startsWith(cs.owner())
                && method.charAt(dot) == '.' && method.startsWith(cs.name(), dot + 1) && method.endsWith(cs.descriptor());
    }

    /** Whether a method's returned value is one object, followed without a choice. */
    private static boolean single(AVal returned) {
        // not also a parameter another method stored into a field, e.g. a setter's
        return Long.bitCount(returned.params()) + returned.createdSites().size() == 1 && returned.stored().isEmpty();
    }

    /**
     * Returns the calls of the object a call creates: the call itself and its events, in its
     * method and in other methods.
     *
     * @param at the call
     * @param path the chain {@code at} was reached by
     * @return the calls, as for {@link #related(CallSite, AVal, CallChain)}
     */
    public List<Reached> createdBy(CallSite at, CallChain path) {
        return at.created() < 0 ? List.of() : related(at, Set.of(at.created()), 0, path);
    }

    /**
     * Returns the calls of the given objects of a call's method and of the objects its parameters
     * are, e.g. of one of the objects a value may be.
     *
     * @param at the call, giving the method
     * @param origins ids of sites of that method creating the objects
     * @param params the method's parameters, as a bit set
     * @param path the chain {@code at} was reached by
     * @return the calls, as for {@link #related(CallSite, AVal, CallChain)}
     */
    public List<Reached> related(CallSite at, Set<Integer> origins, long params, CallChain path) {
        return related(at, origins, params, path, null);
    }

    private List<Reached> related(CallSite at, Set<Integer> origins, long params, CallChain path, Alternative chosen) {
        if (origins.isEmpty() && params == 0) {
            return List.of();
        }
        return related(methodOf(at), origins, params, path, chosen);
    }

    private List<Reached> related(int method, Set<Integer> origins, long params, CallChain path, Alternative chosen) {
        final Visit v = new Visit();
        v.chosen = chosen;
        v.object(method, origins, params, path, 0);
        final List<CryptoApiCall> local = new ArrayList<>(v.local);
        local.sort((a, b) -> Integer.compare(positions.get(a), positions.get(b)));
        final List<Reached> result = new ArrayList<>();
        for (CryptoApiCall c : local) {
            result.add(new Reached(c, path));
        }
        for (Reached r : v.remote.values()) {
            if (!v.local.contains(r.call())) {
                result.add(r);
            }
        }
        return result;
    }

    /**
     * The objects a value may be, each identified by where it's created: followed out of the
     * methods whose results they are and to the arguments of the callers on the chain, up to the
     * calls to specified APIs creating them.
     *
     * @param at the call whose value it is
     * @param value the value
     * @param path the chain {@code at} was reached by
     * @return the objects a specified API creates or is called on; none for one nothing is known of,
     *         e.g. a parameter of the method the chain starts in
     */
    List<ObjectId> objects(CallSite at, AVal value, CallChain path) {
        final Set<ObjectId> result = new LinkedHashSet<>();
        resolve(methodOf(at), value.createdSites(), value.params(), path, result, new HashSet<>());
        return List.copyOf(result);
    }

    private void resolve(int method, Set<Integer> origins, long params, CallChain path, Set<ObjectId> result,
            Set<Visited> visited) {
        final MethodSummary s = summary(method);
        if (s == null) {
            return;
        }
        for (int o : new TreeSet<>(origins)) {
            if (!visited.add(new Visited(method, o, path))) {
                continue;
            }
            if (creation(s, o) != null) {
                // also of a call standing for its receiver, e.g. generateKey: the key, not the generator
                result.add(new ObjectId(method, o, path, 0));
                continue;
            }
            final Refs receiver = s.receivers().get(o);
            if (receiver != null) {
                resolve(method, receiver.origins(), receiver.params(), path, result, visited);
                continue;
            }
            final CallSite call = s.returning().get(o);
            if (call != null && !path.contains(call)) {
                final int callee = source.target(method, call);
                final Analyzer.MethodResult m = source.result(callee);
                if (m != null) {
                    final AVal returned = m.returned();
                    resolve(callee, returned.createdSites(), returned.params(), path.enter(call), result, visited);
                    for (AVal.StoredParam sp : returned.stored()) {
                        for (CallSite x : callsTo(sp.method())) {
                            if (sp.index() < x.args().length) {
                                final AVal arg = x.args()[sp.index()];
                                resolve(methodOf(x), arg.createdSites(), arg.params(), CallChain.ROOT, result, visited);
                            }
                        }
                    }
                }
            } else {
                // created by code without a spec: known by the calls on it, here or in a helper it's passed to
                final ObjectId id = new ObjectId(method, o, path, 0);
                if (!calls(id).isEmpty()) {
                    result.add(id);
                }
            }
        }
        if (path.isRoot()) {
            return;
        }
        final CallSite x = path.top();
        long p = params;
        while (p != 0) {
            final int k = Long.numberOfTrailingZeros(p);
            p &= p - 1;
            if (k < x.args().length) {
                resolve(methodOf(x), x.args()[k].createdSites(), x.args()[k].params(), path.leave(), result, visited);
            }
        }
    }

    /** The first call at a site to a specified API creating an object, or {@code null}. */
    private static CryptoApiCall creation(MethodSummary s, int origin) {
        for (CryptoApiCall c : s.calls()) {
            if (c.site().created() == origin && c.spec().creates() != null) {
                return c;
            }
        }
        return null;
    }

    /**
     * What an object is, as the specs say of the call creating it.
     *
     * @param id the object, created at a site
     * @return its kind, or {@code null} if no specified API creates it
     */
    ObjectKind creates(ObjectId id) {
        final CryptoApiCall c = creation(summary(id.method()), id.origin());
        return c == null ? null : c.spec().creates();
    }

    /**
     * The calls creating an object, and those on it, wherever it's passed or returned to.
     *
     * @param id the object, created at a site
     * @return the calls, as for {@link #related(CallSite, AVal, CallChain)}
     */
    List<Reached> calls(ObjectId id) {
        final MethodSummary s = summary(id.method());
        if (s.receivers().containsKey(id.origin())) {
            // the object of a call standing for its receiver, e.g. generateKey's key: the calls
            // related to it are the receiver's
            return s.calls().stream().filter(c -> c.site().created() == id.origin()).map(c -> new Reached(c, id.path()))
                    .toList();
        }
        return related(id.method(), Set.of(id.origin()), 0, id.path(), null);
    }

    /**
     * A visited object or parameter of a method, on a chain.
     *
     * @param method the method's id
     * @param slot an origin, or {@code -1 - k} for parameter {@code k}
     * @param chain the chain it was visited on
     */
    private record Visited(int method, int slot, CallChain chain) {
    }

    /** One resolution: the calls found, and what was visited. */
    private final class Visit {
        /** Calls of the starting method's objects, on the starting chain. */
        final Set<CryptoApiCall> local = Collections.newSetFromMap(new IdentityHashMap<>());
        /** Calls found in other methods, or on other chains, in the order found. */
        final Map<CryptoApiCall, Reached> remote = new LinkedHashMap<>();
        final Set<Visited> visited = new HashSet<>();
        /**
         * Calls whose result was reached coming out of the callee: their callee isn't entered
         * again from it, as the other objects it returns are other objects, e.g. one per branch.
         */
        final Set<CallSite> returnedThrough = Collections.newSetFromMap(new IdentityHashMap<>());
        /** The object chosen among those a call's result may be, or {@code null}. */
        Alternative chosen;

        /** The objects of a method, given by origins and parameters, as seen on a chain. */
        void object(int method, Set<Integer> origins, long params, CallChain path, int hops) {
            if (method < 0) {
                // a call on the chain in a method the source doesn't have
                return;
            }
            final MethodSummary s = summary(method);
            if (s == null) {
                return;
            }
            final Refs refs = MethodSummary.expand(s.receivers(), origins, params);
            origins = refs.origins();
            params = refs.params();
            final Analyzer.MethodResult m = s.result();
            for (int o : new TreeSet<>(origins)) {
                if (!visited.add(new Visited(method, o, path))) {
                    continue;
                }
                final CreationSite obj = s.objects().get(o);
                if (obj != null) {
                    add(obj.creations(), path, hops);
                    add(obj.events(), path, hops);
                }
                // passed to callees
                for (CallSite cs : m.calls()) {
                    final int callee = source.target(method, cs);
                    if (callee < 0 || path.contains(cs)) {
                        continue;
                    }
                    for (int k = 0; k < cs.args().length; k++) {
                        if (cs.args()[k].createdAt(o)) {
                            parameter(callee, k, path.enter(cs), hops + 1);
                        }
                    }
                }
                // returned to callers
                if (m.returned().createdAt(o)) {
                    returnedBy(method, path, hops + 1);
                }
                // the result of a callee: the object it returns, e.g. a key a helper creates
                final CallSite call = s.returning().get(o);
                if (call != null && !path.contains(call) && !returnedThrough.contains(call)) {
                    final int callee = source.target(method, call);
                    final AVal returned = source.result(callee).returned();
                    if (chosen != null && chosen.call() == call) {
                        enter(chosen, path, hops + 1);
                    } else if (single(returned)) {
                        object(callee, returned.createdSites(), returned.params(), path.enter(call), hops + 1);
                    }
                }
            }
            long p = params;
            while (p != 0) {
                final int k = Long.numberOfTrailingZeros(p);
                p &= p - 1;
                argumentOf(k, path, hops + 1);
            }
        }

        /** The object chosen among those a call's result may be. */
        void enter(Alternative a, CallChain path, int hops) {
            final int callee = source.target(methodOf(a.call()), a.call());
            if (a instanceof Created c) {
                object(callee, Set.of(c.origin()), 0, path.enter(c.call()), hops);
            } else if (a instanceof Passed p) {
                object(callee, Set.of(), 1L << p.param(), path.enter(p.call()), hops);
            } else if (a instanceof Stored st) {
                // what the storing call passes, as seen in its method: no chain leads there
                final AVal arg = st.storing().args()[st.param()];
                object(methodOf(st.storing()), arg.createdSites(), arg.params(), CallChain.ROOT, hops);
            }
        }

        /** A method's parameter, as seen on a chain ending with the call into it. */
        void parameter(int method, int k, CallChain path, int hops) {
            if (!visited.add(new Visited(method, -1 - k, path))) {
                return;
            }
            final MethodSummary s = summary(method);
            if (s == null) {
                return;
            }
            add(s.parameterEvents().getOrDefault(k, List.of()), path, hops);
            final Analyzer.MethodResult m = s.result();
            // passed on to further callees
            for (CallSite cs : m.calls()) {
                final int callee = source.target(method, cs);
                if (callee < 0 || path.contains(cs)) {
                    continue;
                }
                for (int j = 0; j < cs.args().length; j++) {
                    if ((cs.args()[j].params() & (1L << k)) != 0) {
                        parameter(callee, j, path.enter(cs), hops + 1);
                    }
                }
            }
            // returned unchanged: the caller receives the same object
            if ((m.returned().params() & (1L << k)) != 0) {
                returnedBy(method, path, hops + 1);
            }
        }

        /** The object a method returns, received by its caller on the chain, or by all callers. */
        void returnedBy(int method, CallChain path, int hops) {
            if (!path.isRoot()) {
                final CallSite x = path.top();
                if (x.created() >= 0) {
                    returnedThrough.add(x);
                    object(methodOf(x), Set.of(x.created()), 0, path.leave(), hops);
                }
                return;
            }
            for (MethodSource.Caller c : source.callers(method)) {
                final CallSite x = c.site();
                if (x.created() >= 0) {
                    returnedThrough.add(x);
                    object(c.method(), Set.of(x.created()), 0, CallChain.ROOT, hops);
                }
            }
        }

        /**
         * The argument a method's parameter is, from the caller on the chain. At the root there is
         * no caller to take it from: each caller passing an object is a root of its own, entering
         * this method on its chain, and merging all callers' objects into one event would lose
         * which caller passed which.
         */
        void argumentOf(int p, CallChain path, int hops) {
            if (path.isRoot()) {
                return;
            }
            final CallSite x = path.top();
            if (p < x.args().length) {
                object(methodOf(x), x.args()[p].createdSites(), x.args()[p].params(), path.leave(), hops);
            }
        }

        private void add(List<CryptoApiCall> found, CallChain path, int hops) {
            for (CryptoApiCall c : found) {
                if (hops == 0) {
                    local.add(c);
                } else {
                    remote.putIfAbsent(c, new Reached(c, path));
                }
            }
        }
    }
}
