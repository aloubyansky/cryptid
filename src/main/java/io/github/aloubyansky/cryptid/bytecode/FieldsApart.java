package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BiPredicate;

/**
 * Which fields are told apart by object: read from what {@link ProgramHeap} holds for the objects,
 * once all that may store into them is interpreted, in place of one value for all objects.
 *
 * <p>
 * Fields are asked for while interpreting and by questions, by any thread, and decided between, in
 * {@link #next}.
 */
final class FieldsApart {

    /**
     * What a round goes on with.
     *
     * @param toAsk the methods to interpret, by artifact
     * @param told the fields to be read again
     */
    record Next(Map<String, Set<String>> toAsk, List<String> told) {

        boolean none() {
            return toAsk.isEmpty() && told.isEmpty();
        }
    }

    private final ProgramHeap heap;
    private final StoresAtCalls stores;
    private final KeptResults kept;
    /** Whether a method of an artifact may run, by the artifact's path and the method's key. */
    private final BiPredicate<String, String> runs;
    /** The fields read that are to be told apart by object. */
    private final Set<String> readApart = ConcurrentHashMap.newKeySet();
    /**
     * Those of them that hold several constants, or one and something unknown, which may be of
     * different objects: for the others, there's nothing to tell apart.
     */
    private final Set<String> worthTellingApart = ConcurrentHashMap.newKeySet();
    /**
     * Those of these decided once they were known to be: a question only takes such an answer, so that
     * it's the same whatever was asked before.
     */
    private final Set<String> decided = ConcurrentHashMap.newKeySet();
    /** Whether questions asked since the last round wait for a field to be told apart. */
    private final AtomicBoolean fieldsAsked = new AtomicBoolean();
    /** Those of them it's known of what's stored into which object -> whether that's all. */
    private final Map<String, Boolean> toldApart = new ConcurrentHashMap<>();
    /** Methods interpreting was asked for to know that. */
    private final Set<StoresAtCalls.Method> askedToTellApart = new HashSet<>();
    /** Fields questions ask who gives their values for -> whether all that may is interpreted. */
    private final Map<String, Boolean> asked = new ConcurrentHashMap<>();

    FieldsApart(ProgramHeap heap, StoresAtCalls stores, KeptResults kept, BiPredicate<String, String> runs) {
        this.heap = heap;
        this.stores = stores;
        this.kept = kept;
        this.runs = runs;
    }

    /** What a field holds on the objects read, while interpreting, see {@link ExternalReturns#held}. */
    AVal held(String artifact, String method, String field, Collection<Integer> objects, AVal value) {
        if (!runs.test(artifact, method)) {
            return value;
        }
        if (value.mayDifferByObject()) {
            worthTellingApart.add(field);
        }
        final Boolean all = toldApart.get(field);
        return all == null ? AVal.PENDING : all ? heap.held(objects, field, value) : value;
    }

    /** The same for a question, see {@link ExternalReturns#heldOnceKnown}. */
    AVal heldOnceKnown(String artifact, String method, String field, Collection<Integer> objects, AVal value) {
        if (!value.mayDifferByObject() || !runs.test(artifact, method)) {
            return value;
        }
        if (!decided.contains(field)) {
            worthTellingApart.add(field);
            readApart.add(field);
            fieldsAsked.set(true);
            kept.leaveOpen();
            return value;
        }
        return toldApart.get(field) ? heap.held(objects, field, value) : value;
    }

    /** Has a field told apart, see {@link ExternalReturns#requestHeld}. */
    void requestHeld(String field) {
        readApart.add(field);
    }

    /** Has all interpreted that may give the fields a method stores a parameter into: open until it is. */
    void needGivers(AVal.StoredParam stored) {
        for (String field : stores.fieldsStoring(stored.method(), stored.index())) {
            if (!asked.computeIfAbsent(field, k -> false)) {
                fieldsAsked.set(true);
                kept.leaveOpen();
            }
        }
    }

    /** Whether questions asked since the last time wait for a field. */
    boolean takeAsked() {
        return fieldsAsked.getAndSet(false);
    }

    /**
     * Finds out which objects hold what of the fields read, once nothing is left to interpret.
     *
     * @return the methods to interpret that may store into them, and the fields now known
     */
    Next next() {
        final Set<String> changed = heap.takeChanged();
        final Map<String, Set<String>> toAsk = new TreeMap<>();
        final List<String> tell = new ArrayList<>();
        for (String field : new TreeSet<>(readApart)) {
            if (!worthTellingApart.contains(field)) {
                // Must be decided here, with nothing left to interpret, not when it's read: what it holds
                // may still grow then, and what's given for it once stays
                if (toldApart.putIfAbsent(field, false) == null) {
                    tell.add(field);
                }
                continue;
            }
            final StoresAtCalls.Open open = stores.open(field);
            boolean all = open.unseen().isEmpty();
            boolean asked = false;
            for (StoresAtCalls.Method m : open.missing()) {
                if (askedToTellApart.add(m)) {
                    toAsk.computeIfAbsent(m.artifact(), k -> new TreeSet<>()).add(m.name());
                }
                if (toAsk.getOrDefault(m.artifact(), Set.of()).contains(m.name())) {
                    asked = true;
                } else {
                    // it was asked for, and there's nothing to interpret
                    all = false;
                }
            }
            if (!asked) {
                final Boolean before = toldApart.put(field, all);
                decided.add(field);
                if (before == null || before != all || changed.contains(field)) {
                    tell.add(field);
                }
            }
        }
        for (String field : new TreeSet<>(asked.keySet())) {
            if (!asked.get(field)) {
                boolean waits = false;
                for (StoresAtCalls.Method m : stores.open(field, true).missing()) {
                    if (askedToTellApart.add(m)) {
                        toAsk.computeIfAbsent(m.artifact(), k -> new TreeSet<>()).add(m.name());
                    }
                    waits |= toAsk.getOrDefault(m.artifact(), Set.of()).contains(m.name());
                }
                asked.put(field, !waits);
            }
        }
        return new Next(toAsk, tell);
    }
}
