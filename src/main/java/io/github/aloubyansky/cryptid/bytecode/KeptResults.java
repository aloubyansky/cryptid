package io.github.aloubyansky.cryptid.bytecode;

import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Function;
import java.util.function.Supplier;

import io.github.aloubyansky.cryptid.program.Program;

/**
 * What questions are answered from: the interpretations of the methods asked for, final once kept,
 * and the same whatever was asked before. A question needing a method that isn't among them is open: it
 * has no answer yet, and the method is noted for the next round.
 *
 * <p>
 * Thread-safe while questions are asked; results are added between rounds of questions only.
 */
final class KeptResults {

    /** Of a method that isn't there, e.g. of a copy the class table didn't keep. */
    private static final MethodResult EMPTY = new MethodResult("", "", "", List.of(), AVal.UNKNOWN);

    private final Program program;
    /** artifact path -> method key -> its interpretation there */
    private final Map<String, Map<String, MethodResult>> results = new ConcurrentHashMap<>();
    /** artifact path -> its methods that questions need and that aren't interpreted yet, for the next round */
    private final Map<String, Set<String>> missing = new ConcurrentHashMap<>();
    /** Whether the question a thread is asking needs something not known yet. */
    private final ThreadLocal<boolean[]> open = ThreadLocal.withInitial(() -> new boolean[1]);
    private final List<Answers<?>> shared = new CopyOnWriteArrayList<>();

    KeptResults(Program program) {
        this.program = program;
    }

    /** The interpretations kept of an artifact's methods, those not interpreted yet noted. */
    Map<String, MethodResult> of(String artifact, Collection<String> methods) {
        final Map<String, MethodResult> done = results.computeIfAbsent(artifact, k -> new ConcurrentHashMap<>());
        if (program.artifact(artifact) != null) {
            for (String m : methods) {
                if (!done.containsKey(m)) {
                    need(artifact, m);
                }
            }
        }
        return done;
    }

    /** Notes a method for the next round: the question asked is open. */
    void need(String artifact, String method) {
        missing.computeIfAbsent(artifact, k -> ConcurrentHashMap.newKeySet()).add(method);
        leaveOpen();
    }

    /** Says that the question a thread asks can't be answered before the next round. */
    void leaveOpen() {
        open.get()[0] = true;
    }

    /** Whether the question a thread asks has no answer yet. */
    boolean open() {
        return open.get()[0];
    }

    /** Asks a question: its answer, or empty if it's open. */
    <T> Optional<T> ask(Supplier<T> question) {
        final boolean[] asking = open.get();
        final boolean before = asking[0];
        asking[0] = false;
        try {
            final T answer = question.get();
            return asking[0] ? Optional.empty() : Optional.of(answer);
        } catch (RuntimeException e) {
            // from what isn't there yet; if not, it's thrown again when nothing is missing
            if (asking[0]) {
                return Optional.empty();
            }
            throw e;
        } finally {
            asking[0] = before;
        }
    }

    /** Whether methods were noted since the last round. */
    boolean anyMissing() {
        return !missing.isEmpty();
    }

    /** The methods noted since the last round, sorted, by artifact; what was answered without them goes. */
    Map<String, List<String>> takeMissing() {
        final Map<String, List<String>> taken = new TreeMap<>();
        missing.forEach((artifact, methods) -> taken.put(artifact, methods.stream().sorted().toList()));
        missing.clear();
        for (Answers<?> a : shared) {
            a.partial.clear();
        }
        return taken;
    }

    /**
     * Keeps a method's interpretation, unless one is kept already.
     *
     * @param result the interpretation, {@code null} if there's none
     */
    void keep(String artifact, String method, MethodResult result) {
        results.computeIfAbsent(artifact, k -> new ConcurrentHashMap<>()).putIfAbsent(method,
                result == null ? EMPTY : result);
    }

    /**
     * The interpretation kept of a method, the one given if there's none: not equal ones another round may
     * have made since, as a value's route is calls of theirs, compared by identity.
     */
    MethodResult kept(String artifact, MethodResult latest) {
        return results.get(artifact).merge(latest.method(), latest, (known, l) -> known == EMPTY ? l : known);
    }

    /** The number of artifacts asked about. */
    int artifacts() {
        return results.size();
    }

    /** Answers found once for all questions needing them. */
    <T> Answers<T> answers(Function<String, T> find) {
        final Answers<T> a = new Answers<>(find);
        shared.add(a);
        return a;
    }

    /**
     * What's found once for all asking it; if it needs a method not interpreted yet, once until the next
     * round, and whoever asks has no answer yet either.
     */
    final class Answers<T> {
        private final Function<String, T> find;
        private final Map<String, T> answers = new ConcurrentHashMap<>();
        /** Those found with something not known yet left out: until the next round. */
        private final Map<String, T> partial = new ConcurrentHashMap<>();

        private Answers(Function<String, T> find) {
            this.find = find;
        }

        T of(String key) {
            final T known = answers.get(key);
            if (known != null) {
                return known;
            }
            final boolean[] asking = open.get();
            final T soFar = partial.get(key);
            if (soFar != null) {
                asking[0] = true;
                return soFar;
            }
            // whether this one is open, not what the thread asked before it
            final boolean before = asking[0];
            asking[0] = false;
            final T found;
            final boolean incomplete;
            try {
                found = find.apply(key);
            } finally {
                incomplete = asking[0];
                asking[0] |= before;
            }
            final T raced = (incomplete ? partial : answers).putIfAbsent(key, found);
            return raced == null ? found : raced;
        }
    }
}
