package io.github.aloubyansky.cryptid.bytecode;

import java.io.IOException;
import java.util.List;
import java.util.Map;

import io.github.aloubyansky.cryptid.util.Parallel;

/**
 * Interprets what questions need, in rounds: the methods noted, with what they depend on, then
 * what the program's objects hold by them, which may need more, until nothing is left. Then what was
 * noted is kept. No question may be asked meanwhile.
 */
final class Rounds {

    private final ArtifactAnalyses analyses;
    private final KeptResults kept;
    private final FieldsApart fields;
    private final StoresAtCalls stores;
    private int count;

    Rounds(ArtifactAnalyses analyses, KeptResults kept, FieldsApart fields, StoresAtCalls stores) {
        this.analyses = analyses;
        this.kept = kept;
        this.fields = fields;
        this.stores = stores;
    }

    /**
     * Interprets what questions asked since the last round needed.
     *
     * @return {@code false} if there was nothing: none of them is open
     */
    boolean next(Parallel parallel) throws IOException {
        if (!fields.takeAsked() && !kept.anyMissing()) {
            return false;
        }
        final Map<String, List<String>> asked = kept.takeMissing();
        final List<String> artifacts = List.copyOf(asked.keySet());
        parallel.apply(artifacts, a -> {
            analyses.ask(a, asked.get(a));
            return null;
        });
        do {
            analyses.interpret(parallel);
            fillHeap();
        } while (tellApart());
        parallel.apply(artifacts, a -> {
            keep(a, asked.get(a));
            return null;
        });
        count++;
        return true;
    }

    /** The rounds so far. */
    int count() {
        return count;
    }

    /** Has the program's objects hold what the methods interpreted store. */
    private void fillHeap() {
        for (String a : analyses.artifacts()) {
            final Analyzer analyzer = analyses.of(a);
            stores.add(a, analyzer.objects(), analyzer.takeLatest());
        }
        stores.settle();
    }

    /** Goes on with the fields told apart by object; whether there's something to interpret again. */
    private boolean tellApart() {
        final FieldsApart.Next next = fields.next();
        next.toAsk().forEach(analyses::ask);
        if (!next.told().isEmpty()) {
            analyses.heldChanged(next.told());
        }
        return !next.none();
    }

    /** Keeps the interpretations of methods a round was for. */
    private void keep(String artifact, List<String> methods) {
        final Analyzer analyzer = analyses.of(artifact);
        synchronized (analyzer) {
            for (String m : methods) {
                kept.keep(artifact, m, analyzer.result(m));
            }
            // and the closure's, final too: what's kept doesn't depend on what other rounds
            // interpret, e.g. the calls setting up objects (ObjectCalls)
            for (String m : analyzer.closure(methods)) {
                final MethodResult r = analyzer.result(m);
                if (r != null) {
                    kept.keep(artifact, m, r);
                }
            }
        }
    }
}
