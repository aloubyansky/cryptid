package io.github.aloubyansky.cryptid.bytecode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import java.time.Duration;

import org.junit.jupiter.api.Test;

/** Questions waiting by a count, as {@link Workers} drives sites. */
class WorkersTest {

    /**
     * Work on a site failing leaves what it had queued counted: a question waiting on it fails too,
     * rather than waiting for good.
     */
    @Test
    void failureFailsOtherQuestions() {
        final Workers workers = new Workers();
        final Workers.Site site = new Workers.Site(new Analyzer());
        final int first = workers.open();
        final int second = workers.open();
        // a unit queued for the second question, which the failing work never gets to
        workers.count(Workers.bit(second), 1);
        workers.post(site, () -> {
            throw new IllegalArgumentException("boom");
        }, workers.counted(Workers.bit(first)));
        assertEquals("boom", assertThrows(IllegalArgumentException.class, () -> workers.await(first)).getMessage());
        assertTimeoutPreemptively(Duration.ofSeconds(10),
                () -> assertThrows(IllegalStateException.class, () -> workers.await(second)));
    }
}
