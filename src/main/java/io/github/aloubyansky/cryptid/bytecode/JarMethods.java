package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.function.Function;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.program.Types;

/**
 * The methods objects of a JAR are followed through: the JAR's methods detected on, and those reached
 * from them, interpreted once they're reached, e.g. a helper passing a cipher on that calls no
 * specified API itself, or the code asking a crypto provider for a cipher and initializing it.
 *
 * <p>
 * The methods detected on are ids {@code 0} to {@code n - 1}; another one gets the next id when
 * it's first seen. A method's callers are the calls that may run it, in any JAR, through supertypes too (see {@link
 * CallResolver#callsReaching}), or for one of the JAR's own, its own methods' calls running exactly
 * that. Calls are followed into the JAR's own methods only, and of these only into those the ones detected on depend on.
 *
 * <p>
 * Not thread-safe: one per JAR's detection, by one thread at a time.
 */
public final class JarMethods implements MethodSource {

    /** A method reached: its interpretation, {@code null} while it isn't known, and where it is. */
    private record Reached(String method, MethodResult result, ArtifactCoordinates artifact, String prefix) {
    }

    private final Set<String> followed;
    private final Types ownTypes;
    private final String ownPrefix;
    private final int detected;
    private final Function<String, MethodResult> interpreted;
    private final Function<String, List<Call>> reaching;
    private final BooleanSupplier open;
    private final Function<String, Types> typesOf;
    /** artifact path -> the class table as it sees it, made once per detection: {@code Types} isn't thread-safe */
    private final Map<String, Types> types = new HashMap<>();
    /** The methods by id. */
    private final List<Reached> methods = new ArrayList<>();
    /** The ids of the JAR's own methods, by {@code owner.name+descriptor}. */
    private final Map<String, Integer> ownIds = new HashMap<>();
    private final Map<MethodResult, Integer> otherIds = new IdentityHashMap<>();
    private final Map<Integer, List<Caller>> callers = new HashMap<>();

    /**
     * Creates the methods of a JAR.
     *
     * @param detected the JAR's methods to detect on, those that may contain crypto events
     * @param followed the JAR's methods objects are followed through, {@code owner.name+descriptor}: those
     *        detected on and those their values depend on
     * @param types the class table as the JAR sees it
     * @param artifact the JAR's path in the class table, e.g. {@code g/a/v}
     * @param interpreted a method of the JAR, by {@code owner.name+descriptor}, {@code null} if there's none or
     *        it isn't interpreted yet, e.g. {@link CallResolver#method}
     * @param reaching the calls that may run a method, by {@code owner.name+descriptor}, in any
     *        artifact, e.g. {@link CallResolver#callsReaching}
     * @param open whether what {@code reaching} gave may lack calls, their methods not being
     *        interpreted yet ({@link CallResolver#open}): it isn't kept then
     * @param typesOf makes the class table as an artifact sees it, by its path, e.g. from {@link
     *        CallResolver#view}; asked once per artifact
     */
    public JarMethods(List<MethodResult> detected, Set<String> followed, Types types, String artifact,
            Function<String, MethodResult> interpreted,
            Function<String, List<Call>> reaching,
            BooleanSupplier open,
            Function<String, Types> typesOf) {
        this.followed = followed;
        this.ownTypes = types;
        this.ownPrefix = artifact + "/";
        this.detected = detected.size();
        this.interpreted = interpreted;
        this.reaching = reaching;
        this.open = open;
        this.typesOf = typesOf;
        for (MethodResult m : detected) {
            ownIds.put(m.method(), methods.size());
            methods.add(new Reached(m.method(), m, null, ownPrefix));
        }
    }

    @Override
    public int[] methods() {
        final int[] ids = new int[detected];
        for (int i = 0; i < detected; i++) {
            ids[i] = i;
        }
        return ids;
    }

    @Override
    public int target(int caller, CallSite call) {
        if (!isOwn(caller)) {
            return -1;
        }
        String runs = call.runs(ownTypes);
        if (runs == null && !call.name().equals("<init>")) {
            runs = ownTypes.declared(call.owner(), call.name() + call.descriptor());
        }
        if (runs == null) {
            runs = call.owner() + "." + call.name() + call.descriptor();
        }
        return followed.contains(runs) ? own(runs, null) : -1;
    }

    @Override
    public List<Caller> callers(int method) {
        final List<Caller> known = callers.get(method);
        if (known != null) {
            return known;
        }
        final List<Caller> own = new ArrayList<>();
        final List<Caller> others = new ArrayList<>();
        for (Call c : reaching.apply(methods.get(method).method())) {
            if (!c.prefix().equals(ownPrefix)) {
                others.add(new Caller(id(c.caller(), c.artifact()), c.call()));
            } else if (!isOwn(method)) {
                own.add(new Caller(id(c.caller(), c.artifact()), c.call()));
            } else if (followed.contains(c.caller().method())) {
                final int caller = own(c.caller().method(), c.caller());
                if (target(caller, c.call()) == method) {
                    own.add(new Caller(caller, c.call()));
                }
            }
        }
        own.addAll(others);
        final List<Caller> found = List.copyOf(own);
        if (!open.getAsBoolean()) {
            callers.put(method, found);
        }
        return found;
    }

    @Override
    public Call call(int method, CallSite call) {
        final Reached m = methods.get(method);
        return new Call(result(method), call, m.artifact(), m.prefix());
    }

    @Override
    public int id(MethodResult method, ArtifactCoordinates artifact) {
        final String prefix = artifact == null ? ownPrefix : artifact.path() + "/";
        if (prefix.equals(ownPrefix)) {
            return own(method.method(), method);
        }
        return otherIds.computeIfAbsent(method, k -> add(new Reached(method.method(), method, artifact, prefix)));
    }

    /** The id of a method of this JAR. */
    private int own(String method, MethodResult result) {
        return ownIds.computeIfAbsent(method, k -> add(new Reached(method, result, null, ownPrefix)));
    }

    private int add(Reached method) {
        methods.add(method);
        return methods.size() - 1;
    }

    private boolean isOwn(int method) {
        return methods.get(method).prefix().equals(ownPrefix);
    }

    @Override
    public MethodResult result(int method) {
        final Reached m = methods.get(method);
        if (m.result() != null) {
            return m.result();
        }
        final MethodResult result = interpreted.apply(m.method());
        if (result != null) {
            methods.set(method, new Reached(m.method(), result, m.artifact(), m.prefix()));
        }
        return result;
    }

    @Override
    public ArtifactCoordinates artifact(int method) {
        return methods.get(method).artifact();
    }

    @Override
    public Types types(int method) {
        final String prefix = methods.get(method).prefix();
        return prefix.equals(ownPrefix) || prefix.isEmpty() ? ownTypes
                : types.computeIfAbsent(prefix.substring(0, prefix.length() - 1), typesOf);
    }
}
