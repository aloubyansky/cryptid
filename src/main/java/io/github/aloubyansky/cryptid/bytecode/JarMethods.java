package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.Collections;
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
 * A JAR's interpreted methods and, reached from them, the methods of other JARs calling them,
 * interpreted on demand: for following objects a JAR's methods return to callers elsewhere, e.g. a
 * cipher a crypto provider creates, initialized by the code asking the provider for it.
 *
 * <p>
 * The JAR's own methods are ids {@code 0} to {@code n - 1}, those detected on first, then those
 * objects are only followed through; a method of another JAR gets the next id when it's first seen. Within the JAR, calls run
 * the
 * method of their exact signature and callers are the JAR's own, as before. A method's callers in
 * other JARs are the calls that may run it, through supertypes too (see {@link
 * DemandCallIndex#callsReaching}), each with its caller's interpretation there. A method of
 * another JAR has callers in further JARs, but calls in it aren't followed into callees, and its
 * callers in this JAR aren't asked for, whose interpretation here is another.
 *
 * <p>
 * Not thread-safe: one per JAR's detection, by one thread at a time.
 */
public final class JarMethods implements MethodSource {

    private final MethodSource own;
    private final int ownCount;
    /** the methods detected on, the first of the JAR's own */
    private final int[] detected;
    private final String ownPrefix;
    private final Function<String, List<Callers.Call>> reaching;
    private final BooleanSupplier open;
    private final Function<String, Types> typesOf;
    /** artifact path -> the class table as it sees it, made once per detection: {@code Types} isn't thread-safe */
    private final Map<String, Types> types = new HashMap<>();
    /** id - ownCount -> a call in that method, giving its interpretation and artifact */
    private final List<Callers.Call> others = new ArrayList<>();
    private final Map<Analyzer.MethodResult, Integer> otherIds = new IdentityHashMap<>();
    private final Map<Integer, List<Caller>> callers = new HashMap<>();

    /**
     * Creates the methods of a JAR.
     *
     * @param methods the JAR's methods to detect on, those that may contain crypto events
     * @param interpreted all the JAR's methods interpreted, e.g. {@code methods} with those their
     *        values depend on: objects are followed through them all, as a helper may pass an
     *        object on without calling a specified API itself
     * @param types the class table as the JAR sees it
     * @param artifact the JAR's path in the class table, e.g. {@code g/a/v}
     * @param reaching the calls that may run a method, by {@code owner.name+descriptor}, in any
     *        artifact, e.g. {@link DemandCallIndex#callsReaching}
     * @param open whether what {@code reaching} gave may lack calls, their methods not being
     *        interpreted yet ({@link CallResolver#open}): it isn't kept then
     * @param typesOf makes the class table as an artifact sees it, by its path, e.g. from {@link
     *        CallResolver#view}; asked once per artifact
     */
    public JarMethods(List<Analyzer.MethodResult> methods, List<Analyzer.MethodResult> interpreted, Types types,
            String artifact,
            Function<String, List<Callers.Call>> reaching,
            BooleanSupplier open,
            Function<String, Types> typesOf) {
        final Set<Analyzer.MethodResult> first = Collections.newSetFromMap(new IdentityHashMap<>());
        first.addAll(methods);
        final List<Analyzer.MethodResult> all = new ArrayList<>(Math.max(methods.size(), interpreted.size()));
        all.addAll(methods);
        for (Analyzer.MethodResult m : interpreted) {
            if (!first.contains(m)) {
                all.add(m);
            }
        }
        this.own = MethodSource.of(all, types);
        this.ownCount = all.size();
        this.detected = new int[methods.size()];
        for (int i = 0; i < detected.length; i++) {
            detected[i] = i;
        }
        this.ownPrefix = artifact + "/";
        this.reaching = reaching;
        this.open = open;
        this.typesOf = typesOf;
    }

    @Override
    public int[] methods() {
        return detected.clone();
    }

    @Override
    public int target(int caller, CallSite call) {
        return isOwn(caller) ? own.target(caller, call) : -1;
    }

    @Override
    public List<Caller> callers(int method) {
        final List<Caller> known = callers.get(method);
        if (known != null) {
            return known;
        }
        final List<Caller> result = new ArrayList<>();
        if (method < ownCount) {
            result.addAll(own.callers(method));
        }
        for (Callers.Call c : reaching.apply(result(method).method())) {
            if (!c.prefix().equals(ownPrefix)) {
                result.add(new Caller(other(c), c.call()));
            } else if (method >= ownCount) {
                // of a method on a value's route only; for the others this JAR's calls are found above
                result.add(new Caller(id(c.caller(), c.artifact()), c.call()));
            }
        }
        final List<Caller> found = List.copyOf(result);
        if (!open.getAsBoolean()) {
            callers.put(method, found);
        }
        return found;
    }

    @Override
    public int id(Analyzer.MethodResult method, ArtifactCoordinates artifact) {
        final String prefix = artifact == null ? ownPrefix : artifact.path() + "/";
        final int id = prefix.equals(ownPrefix) ? own.id(method, null) : -1;
        return id >= 0 ? id : other(new Callers.Call(null, null, method, null, artifact, prefix));
    }

    /** Whether a method is of this JAR, also one on a value's route that wasn't among those interpreted for it. */
    private boolean isOwn(int method) {
        return method < ownCount || others.get(method - ownCount).prefix().equals(ownPrefix);
    }

    /** The id of the method a call is in, of another JAR or not among this one's interpreted for it. */
    private int other(Callers.Call c) {
        Integer id = otherIds.get(c.caller());
        if (id == null) {
            id = ownCount + others.size();
            others.add(c);
            otherIds.put(c.caller(), id);
        }
        return id;
    }

    @Override
    public Analyzer.MethodResult result(int method) {
        return method < ownCount ? own.result(method) : others.get(method - ownCount).caller();
    }

    @Override
    public ArtifactCoordinates artifact(int method) {
        return isOwn(method) ? null : others.get(method - ownCount).artifact();
    }

    @Override
    public Types types(int method) {
        if (isOwn(method)) {
            return own.types(0);
        }
        final String prefix = others.get(method - ownCount).prefix();
        return prefix.isEmpty() ? own.types(0)
                : types.computeIfAbsent(prefix.substring(0, prefix.length() - 1), typesOf);
    }
}
