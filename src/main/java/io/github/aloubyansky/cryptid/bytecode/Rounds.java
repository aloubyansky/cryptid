package io.github.aloubyansky.cryptid.bytecode;

import java.util.List;

/**
 * Interprets what questions need, in rounds: the methods noted, with what they read, then what the
 * program's objects hold by them, which may need more, until nothing is left. Then what was noted
 * is kept. No question may be asked meanwhile.
 */
final class Rounds {

    private final Analyzer analyzer;
    private final KeptResults kept;
    private final FieldsApart fields;
    private final StoresAtCalls stores;
    private int count;
    private long nanos;

    Rounds(Analyzer analyzer, KeptResults kept, FieldsApart fields, StoresAtCalls stores) {
        this.analyzer = analyzer;
        this.kept = kept;
        this.fields = fields;
        this.stores = stores;
        analyzer.keepLatest();
    }

    /**
     * Interprets what questions asked since the last round needed.
     *
     * @return {@code false} if there was nothing: none of them is open
     */
    boolean next() {
        if (!fields.takeAsked() && !kept.anyMissing()) {
            return false;
        }
        final long start = System.nanoTime();
        final List<String> asked = kept.takeMissing();
        analyzer.ask(asked);
        do {
            analyzer.runQueued();
            stores.add(analyzer.objects(), analyzer.takeLatest());
            stores.settle();
        } while (tellApart());
        for (String m : asked) {
            kept.keep(m, analyzer.result(m));
        }
        count++;
        nanos += System.nanoTime() - start;
        return true;
    }

    /** The rounds so far. */
    int count() {
        return count;
    }

    /** The time they took. */
    long millis() {
        return nanos / 1_000_000;
    }

    /** Goes on with the fields told apart by object; whether there's something to interpret again. */
    private boolean tellApart() {
        final FieldsApart.Next next = fields.next();
        analyzer.ask(next.toAsk());
        analyzer.heldChanged(next.told());
        return !next.none();
    }
}
