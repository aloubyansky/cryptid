package io.github.aloubyansky.cryptid.bytecode;

import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Has threads interpret in several artifacts until nothing is left to, in any: a round.
 *
 * <p>
 * Each artifact is a {@link Site}: its analyzer, interpreted by one thread at a time, and an inbox
 * of messages other artifacts post to it. A thread working on a site handles its messages, then
 * interprets its queued units until none is, without waiting on another site: a read of another
 * artifact's method posts a message there and gives nothing yet.
 *
 * <p>
 * A site is scheduled while it has messages or is worked on, and interpreting queues units of its
 * own only, so once no site is scheduled, nothing is left and every value is final. A site is
 * counted before what schedules it, another site's work, stops counting.
 *
 * <p>
 * Work on a site failing fails the thread doing it and all others working: what the site had left
 * isn't done, so nothing would be final.
 *
 * <p>
 * Thread-safe.
 */
final class Workers {

    /** An artifact: its analyzer, and messages for it. */
    static final class Site {
        final Analyzer analyzer;
        private final ConcurrentLinkedQueue<Runnable> inbox = new ConcurrentLinkedQueue<>();
        /** Whether it's in the ready queue or being worked on. */
        private final AtomicBoolean scheduled = new AtomicBoolean();

        Site(Analyzer analyzer) {
            this.analyzer = analyzer;
        }
    }

    private final Object lock = new Object();
    /** The sites scheduled. */
    private final AtomicInteger pending = new AtomicInteger();
    /** Threads waiting for a site to be ready. */
    private volatile int waiting;
    private final ConcurrentLinkedQueue<Site> ready = new ConcurrentLinkedQueue<>();
    private final AtomicLong nanos = new AtomicLong();
    private final AtomicLong interpretations = new AtomicLong();
    /** The first failure of work on a site, or {@code null}. */
    private volatile Throwable failure;

    /**
     * Posts a message to a site, handled by the thread working on it.
     *
     * @param site the site
     * @param message what to do, holding its analyzer's monitor
     */
    void post(Site site, Runnable message) {
        site.inbox.add(message);
        schedule(site);
    }

    private void schedule(Site site) {
        if (site.scheduled.compareAndSet(false, true)) {
            pending.incrementAndGet();
            ready.add(site);
            if (waiting > 0) {
                synchronized (lock) {
                    lock.notify();
                }
            }
        }
    }

    private void wakeAll() {
        synchronized (lock) {
            lock.notifyAll();
        }
    }

    /**
     * Works on sites, with the other threads doing so, until none has anything left to do.
     *
     * @throws IllegalStateException if work on a site failed, in another thread or before
     */
    void work() {
        while (pending.get() > 0 && failure == null) {
            final Site site = ready.poll();
            if (site != null) {
                work(site);
                continue;
            }
            synchronized (lock) {
                waiting++;
                try {
                    if (pending.get() > 0 && failure == null && ready.isEmpty()) {
                        lock.wait();
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new IllegalStateException("Interrupted waiting for work", e);
                } finally {
                    waiting--;
                }
            }
        }
        if (failure != null) {
            throw new IllegalStateException("Work on another artifact failed", failure);
        }
    }

    /** Handles a site's messages and interprets its queued units, until it has neither. */
    private void work(Site site) {
        final long t0 = System.nanoTime();
        try {
            synchronized (site.analyzer) {
                final long before = site.analyzer.interpretations;
                try {
                    do {
                        for (Runnable m = site.inbox.poll(); m != null; m = site.inbox.poll()) {
                            m.run();
                        }
                        site.analyzer.runQueued();
                    } while (!site.inbox.isEmpty());
                } finally {
                    interpretations.addAndGet(site.analyzer.interpretations - before);
                }
            }
        } catch (RuntimeException | Error e) {
            if (failure == null) {
                failure = e;
            }
            wakeAll();
            throw e;
        } finally {
            nanos.addAndGet(System.nanoTime() - t0);
            site.scheduled.set(false);
            // posted after the last look at the inbox; before this work stops counting, or a round
            // could end with the message left
            if (!site.inbox.isEmpty()) {
                schedule(site);
            }
            if (pending.decrementAndGet() == 0) {
                wakeAll();
            }
        }
    }

    /**
     * The interpretations of methods in sites so far, for logging.
     *
     * @return the interpretations
     */
    long interpretations() {
        return interpretations.get();
    }

    /**
     * The time spent working on sites so far, for logging.
     *
     * @return milliseconds, summed over threads
     */
    long millis() {
        return nanos.get() / 1_000_000;
    }
}
