package io.github.aloubyansky.cryptid.util;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;

import org.jboss.logging.Logger;

/**
 * Applies tasks to their inputs, e.g. an analysis's artifacts, in parallel.
 *
 * @param threads how many threads apply a task
 */
public record Parallel(int threads) {

    private static final Logger log = Logger.getLogger(Parallel.class);

    /**
     * A task applied to each input.
     *
     * @param <I> the input
     * @param <O> the result
     */
    @FunctionalInterface
    public interface Task<I, O> {

        /**
         * Applies the task.
         *
         * @param input the input
         * @return the result
         * @throws Exception if it fails, which fails applying it to the inputs
         */
        O apply(I input) throws Exception;
    }

    /**
     * Applies a task to all inputs, without logging progress.
     *
     * @param <I> the inputs
     * @param <O> the results
     * @param inputs the inputs
     * @param task the task
     * @return the results, in the order of the inputs
     * @throws IOException if a task fails, with its exception as the cause, or on interruption
     */
    public <I, O> List<O> apply(List<I> inputs, Task<I, O> task) throws IOException {
        return apply(inputs, task, null);
    }

    /**
     * Applies a task to all inputs, logging progress every 100 inputs.
     *
     * @param <I> the inputs
     * @param <O> the results
     * @param inputs the inputs
     * @param task the task
     * @param verb what the task does, for logging, e.g. {@code Analyzed}; {@code null} not to log
     * @return the results, in the order of the inputs
     * @throws IOException if a task fails, with its exception as the cause, or on interruption
     */
    public <I, O> List<O> apply(List<I> inputs, Task<I, O> task, String verb) throws IOException {
        final AtomicInteger progress = new AtomicInteger();
        final ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            final List<Future<O>> futures = new ArrayList<>(inputs.size());
            for (I input : inputs) {
                futures.add(pool.submit(() -> {
                    final O out = task.apply(input);
                    final int n = progress.incrementAndGet();
                    if (verb != null && n % 100 == 0) {
                        log.infof("%s %d/%d", verb, n, inputs.size());
                    }
                    return out;
                }));
            }
            final List<O> results = new ArrayList<>(inputs.size());
            for (Future<O> f : futures) {
                results.add(f.get());
            }
            return results;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted", e);
        } catch (ExecutionException e) {
            throw new IOException(e.getCause());
        } finally {
            pool.shutdownNow();
        }
    }
}
