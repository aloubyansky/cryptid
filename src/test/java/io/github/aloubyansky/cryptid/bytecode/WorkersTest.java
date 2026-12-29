package io.github.aloubyansky.cryptid.bytecode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;

/** Work on several sites, as {@link Workers} shares it. */
class WorkersTest {

    /** Work on a site failing leaves what it had to do undone: every thread working fails, rather than taking it for done. */
    @Test
    void failureFailsAllWorking() throws Exception {
        final Workers workers = new Workers();
        final CountDownLatch started = new CountDownLatch(1);
        final CountDownLatch fail = new CountDownLatch(1);
        workers.post(new Workers.Site(new Analyzer()), () -> {
            started.countDown();
            await(fail);
            throw new IllegalArgumentException("boom");
        });
        final AtomicReference<Throwable> first = new AtomicReference<>();
        final Thread failing = new Thread(() -> first.set(assertThrows(RuntimeException.class, workers::work)));
        failing.start();
        await(started);
        final AtomicReference<Throwable> second = new AtomicReference<>();
        final Thread waiting = new Thread(() -> second.set(assertThrows(RuntimeException.class, workers::work)));
        waiting.start();
        fail.countDown();
        failing.join(10_000);
        waiting.join(10_000);
        assertEquals("boom", first.get().getMessage());
        assertEquals(first.get(), second.get().getCause());
    }

    /** Sites posting to each other are all done when any thread stops working, however the work is shared. */
    @Test
    void worksUntilNothingIsLeftInAnySite() {
        for (int run = 0; run < 200; run++) {
            final Workers workers = new Workers();
            final List<Workers.Site> sites = List.of(new Workers.Site(new Analyzer()), new Workers.Site(new Analyzer()),
                    new Workers.Site(new Analyzer()));
            final AtomicInteger left = new AtomicInteger(300);
            workers.post(sites.get(0), () -> passOn(workers, sites, 0, left));
            workers.post(sites.get(1), () -> passOn(workers, sites, 1, left));
            assertTimeoutPreemptively(Duration.ofSeconds(10), () -> {
                final AtomicInteger seen = new AtomicInteger();
                final List<Thread> threads = List.of(new Thread(() -> stop(workers, left, seen)),
                        new Thread(() -> stop(workers, left, seen)), new Thread(() -> stop(workers, left, seen)));
                threads.forEach(Thread::start);
                for (Thread t : threads) {
                    t.join();
                }
                assertEquals(0, seen.get());
            });
        }
    }

    private static void stop(Workers workers, AtomicInteger left, AtomicInteger seen) {
        workers.work();
        seen.addAndGet(Math.max(0, left.get()));
    }

    private static void passOn(Workers workers, List<Workers.Site> sites, int at, AtomicInteger left) {
        if (left.decrementAndGet() > 0) {
            final int next = (at + 1) % sites.size();
            workers.post(sites.get(next), () -> passOn(workers, sites, next, left));
        }
    }

    private static void await(CountDownLatch latch) {
        try {
            latch.await();
        } catch (InterruptedException e) {
            throw new IllegalStateException(e);
        }
    }
}
