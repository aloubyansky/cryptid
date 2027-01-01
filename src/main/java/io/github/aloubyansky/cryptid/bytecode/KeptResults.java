package io.github.aloubyansky.cryptid.bytecode;

import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * What questions are answered from: the interpretations of the methods asked for, final once kept,
 * and the same whatever was asked before. A question needing a method that isn't among them is open: it
 * has no answer yet, and the method is noted for the next round.
 *
 * <p>
 * Thread-safe while questions are asked; results are added between rounds of questions only.
 */
final class KeptResults {

    /** Of a method that isn't there. */
    private static final MethodResult EMPTY = new MethodResult("", "", "", List.of(), AVal.UNKNOWN);

    private final Set<String> classes;
    /** Method -> its interpretation. */
    private final Map<String, MethodResult> results = new ConcurrentHashMap<>();
    /** The methods questions need that aren't interpreted yet, for the next round. */
    private final Set<String> missing = ConcurrentHashMap.newKeySet();
    /** Whether the question a thread is asking needs something not known yet. */
    private final ThreadLocal<boolean[]> open = ThreadLocal.withInitial(() -> new boolean[1]);
    private final List<Answers<?>> shared = new CopyOnWriteArrayList<>();

    /** Keeps results of a program, by the names of its classes: others' methods are never interpreted. */
    KeptResults(Set<String> classes) {
        this.classes = classes;
    }

    /** The interpretations kept, those of some methods not interpreted yet noted: the question asked is open. */
    Map<String, MethodResult> of(Collection<String> methods) {
        for (String m : methods) {
            if (!results.containsKey(m) && classes.contains(m.substring(0, m.indexOf('.')))) {
                missing.add(m);
                leaveOpen();
            }
        }
        return results;
    }

    /** The interpretation kept of a method, or {@code null} if it isn't interpreted yet, which is noted. */
    MethodResult of(String method) {
        return of(List.of(method)).get(method);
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

    /** The methods noted since the last round, sorted; what was answered without them goes. */
    List<String> takeMissing() {
        final List<String> taken = missing.stream().sorted().toList();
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
    void keep(String method, MethodResult result) {
        results.putIfAbsent(method, result == null ? EMPTY : result);
    }

    /**
     * The interpretation kept of a method, the one given if there's none: not equal ones another round may
     * have made since, as a value's chain is calls of theirs, compared by identity.
     */
    MethodResult kept(MethodResult latest) {
        return results.merge(latest.method(), latest, (known, l) -> known == EMPTY ? l : known);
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
