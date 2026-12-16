package io.github.aloubyansky.cryptid.bytecode;

import java.util.Arrays;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Drives the {@link Analyzer}s of several artifacts from one pool of threads, those asking
 * questions, and tells a question when its answer is settled.
 *
 * <p>
 * Each artifact is a {@link Site}: its analyzer, interpreted by one thread at a time holding its
 * monitor, and an inbox of messages other artifacts and questions post to it. A thread working on
 * a site handles its messages, then interprets its queued units until none is, without waiting on
 * another site: a read of another artifact's method posts a message there and gives nothing yet.
 *
 * <p>
 * A question has an id, and the units it depends on carry its bit ({@link Worklist#spread}): a
 * unit queued or being interpreted counts once for each question in its bits, as does a message
 * posted for them until it's handled. A question is answered when its count is zero: then nothing
 * it depends on is queued, being interpreted or on its way, and its units' values are final. The
 * thread asking works on any site with work until then. Counts are raised before they're lowered:
 * what an interpretation or a message queues is counted before its own count drops.
 *
 * <p>
 * Work on a site failing fails the thread doing it, and every question waiting from then on: what
 * the site had queued stays counted, so no count it's in would reach zero.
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
    /** The questions not answered yet, as bits; replaced, not changed. */
    private volatile long[] active = new long[1];
    /** Per question id, what it waits for. */
    private volatile AtomicInteger[] counts = new AtomicInteger[64];
    /** Guarded by {@link #lock}. */
    private int next;
    /** Threads waiting for work or an answer. */
    private volatile int waiting;
    private final ConcurrentLinkedQueue<Site> ready = new ConcurrentLinkedQueue<>();
    private final AtomicLong nanos = new AtomicLong();
    private final AtomicLong interpretations = new AtomicLong();
    /** The first failure of work on a site, or {@code null}. */
    private volatile Throwable failure;

    /**
     * Opens a question.
     *
     * <p>
     * Ids aren't used again: a closed question's bit stays in the units and summaries it reached,
     * and a new question given its id would find them reached already and not spread to what they
     * depend on. So bit sets are as long as the highest id reaching them: a run asks 131 questions
     * on Jenkins, 548 on Keycloak, 772 on WildFly (2026-12-16), 13 words at most. If runs ask far
     * more, bits relative to the lowest open question would keep them short.
     *
     * @return its id, not used again
     */
    int open() {
        synchronized (lock) {
            final int id = next++;
            AtomicInteger[] c = counts;
            if (id == c.length) {
                c = Arrays.copyOf(c, id * 2);
            }
            c[id] = new AtomicInteger();
            counts = c;
            final long[] a = Arrays.copyOf(active, Math.max(active.length, (id >> 6) + 1));
            a[id >> 6] |= 1L << id;
            active = a;
            return id;
        }
    }

    /** Closes an answered question: its bits stop counting. */
    void close(int id) {
        synchronized (lock) {
            final long[] a = active.clone();
            a[id >> 6] &= ~(1L << id);
            active = a;
        }
    }

    /** A question's bit, as units carry it. */
    static long[] bit(int id) {
        final long[] b = new long[(id >> 6) + 1];
        b[id >> 6] = 1L << id;
        return b;
    }

    /**
     * Counts something pending, a unit or a message, for the open questions among bits.
     *
     * @param bits question bits, or {@code null}
     * @param delta 1 when it becomes pending, -1 when it stops
     */
    void count(long[] bits, int delta) {
        if (bits == null) {
            return;
        }
        final long[] a = active;
        final int n = Math.min(bits.length, a.length);
        for (int i = 0; i < n; i++) {
            long w = bits[i] & a[i];
            while (w != 0) {
                final int id = (i << 6) + Long.numberOfTrailingZeros(w);
                w &= w - 1;
                if (counts[id].addAndGet(delta) == 0) {
                    signal();
                }
            }
        }
    }

    /**
     * Counts a message for the open questions among bits, until it's handled.
     *
     * @return the questions counted, for {@link #post}, or {@code null} if none
     */
    long[] counted(long[] bits) {
        if (bits == null) {
            return null;
        }
        final long[] a = active;
        final int n = Math.min(bits.length, a.length);
        long[] c = null;
        for (int i = 0; i < n; i++) {
            final long w = bits[i] & a[i];
            if (w != 0) {
                if (c == null) {
                    c = new long[n];
                }
                c[i] = w;
            }
        }
        count(c, 1);
        return c;
    }

    /**
     * Posts a message to a site, handled by the thread working on it.
     *
     * @param site the site
     * @param message what to do, holding its analyzer's monitor
     * @param counted the questions it's counted for, from {@link #counted}, released once handled
     */
    void post(Site site, Runnable message, long[] counted) {
        site.inbox.add(counted == null ? message : () -> {
            try {
                message.run();
            } finally {
                count(counted, -1);
            }
        });
        schedule(site);
    }

    private void schedule(Site site) {
        if (site.scheduled.compareAndSet(false, true)) {
            ready.add(site);
            if (waiting > 0) {
                signalOne();
            }
        }
    }

    /**
     * Wakes one waiting thread, e.g. when a single site becomes ready.
     */
    private void signalOne() {
        synchronized (lock) {
            lock.notify();
        }
    }

    /**
     * Wakes all waiting threads, e.g. when a question finishes or work fails.
     */
    private void signal() {
        synchronized (lock) {
            lock.notifyAll();
        }
    }

    /**
     * Works on sites with work until a question is answered.
     *
     * @param id the question
     * @throws IllegalStateException if work on a site failed, here or in another thread
     */
    void await(int id) {
        final AtomicInteger count = counts[id];
        while (count.get() > 0) {
            if (failure != null) {
                throw new IllegalStateException("Work on another artifact failed", failure);
            }
            final Site site = ready.poll();
            if (site != null) {
                if (Thread.holdsLock(site.analyzer)) {
                    ready.add(site);
                    throw new IllegalStateException("Awaiting a question while holding a site's monitor");
                }
                work(site);
                continue;
            }
            synchronized (lock) {
                waiting++;
                try {
                    if (count.get() > 0 && failure == null && ready.isEmpty()) {
                        lock.wait();
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new IllegalStateException("Interrupted waiting for an answer", e);
                } finally {
                    waiting--;
                }
            }
        }
        // a single-site wakeup may have landed on this thread just as its own question finished
        if (waiting > 0 && !ready.isEmpty()) {
            signalOne();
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
            signal();
            throw e;
        } finally {
            site.scheduled.set(false);
            nanos.addAndGet(System.nanoTime() - t0);
            // posted after the last look at the inbox
            if (!site.inbox.isEmpty()) {
                schedule(site);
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
