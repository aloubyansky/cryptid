package io.github.aloubyansky.cryptid.bytecode;

import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

import io.github.aloubyansky.cryptid.program.JarModels;

/**
 * Orders methods by what their values depend on ({@link JarModels#dependencies}): groups of methods
 * depending on each other, the strongly connected components of the dependencies (Tarjan), each
 * after the groups it depends on.
 *
 * <p>
 * A {@link JarModels#closure} holds all a group depends on, so a group interpreted to its fixpoint
 * after those before it gets the same values whichever closure it's first part of.
 */
final class DependencyOrder {

    /** Takes the groups, one after another. */
    @FunctionalInterface
    interface GroupVisitor {
        /**
         * Visits a group of methods depending on each other, or one method.
         *
         * @param methods the indexes of methods; the group's are those of the range, ascending, and
         *        valid during the call only
         * @param from the range's start
         * @param to the range's end, exclusive
         */
        void visit(int[] methods, int from, int to);
    }

    private final List<String> keys;
    private final JarModels models;
    private final Map<String, Integer> ids;
    /** The dependencies of the methods entered, a range each: {@link #next} to {@link #end}. */
    private int[] edges;
    private int edgeCount;
    /** method -> its next dependency to follow */
    private final int[] next;
    private final int[] end;
    private final Consumer<String> addEdge = this::addEdge;

    private DependencyOrder(List<String> keys, JarModels models) {
        this.keys = keys;
        this.models = models;
        final int n = keys.size();
        ids = new HashMap<>(n * 4 / 3 + 1);
        for (int i = 0; i < n; i++) {
            ids.put(keys.get(i), i);
        }
        edges = new int[n * 2 + 8];
        next = new int[n];
        end = new int[n];
    }

    /**
     * Visits the groups of methods, each after those it depends on.
     *
     * @param methods the methods, {@code owner.name+descriptor}; dependencies on others are ignored
     * @param models the classes they're in, indexed
     * @param visitor takes the groups
     */
    static void visit(List<String> methods, JarModels models, GroupVisitor visitor) {
        new DependencyOrder(methods, models).visit(visitor);
    }

    private void addEdge(String method) {
        final Integer id = ids.get(method);
        if (id == null) {
            return;
        }
        if (edgeCount == edges.length) {
            edges = Arrays.copyOf(edges, edgeCount * 2);
        }
        edges[edgeCount++] = id;
    }

    /** Tarjan's algorithm with its own stack, as chains of calls can be longer than a thread's. */
    private void visit(GroupVisitor visitor) {
        final int n = keys.size();
        // in the order entered, from 1; 0 before
        final int[] index = new int[n];
        final int[] low = new int[n];
        // methods entered whose group isn't complete
        final int[] open = new int[n];
        final boolean[] isOpen = new boolean[n];
        final int[] path = new int[n];
        int openCount = 0;
        int entered = 0;
        for (int root = 0; root < n; root++) {
            if (index[root] != 0) {
                continue;
            }
            int depth = 0;
            path[depth++] = root;
            while (depth > 0) {
                final int m = path[depth - 1];
                if (index[m] == 0) {
                    index[m] = low[m] = ++entered;
                    open[openCount++] = m;
                    isOpen[m] = true;
                    next[m] = edgeCount;
                    models.dependencies(keys.get(m), addEdge);
                    end[m] = edgeCount;
                }
                if (next[m] < end[m]) {
                    final int d = edges[next[m]++];
                    if (index[d] == 0) {
                        path[depth++] = d;
                    } else if (isOpen[d]) {
                        low[m] = Math.min(low[m], index[d]);
                    }
                    continue;
                }
                depth--;
                if (depth > 0) {
                    final int dependent = path[depth - 1];
                    low[dependent] = Math.min(low[dependent], low[m]);
                }
                if (low[m] == index[m]) {
                    final int to = openCount;
                    do {
                        isOpen[open[--openCount]] = false;
                    } while (open[openCount] != m);
                    Arrays.sort(open, openCount, to);
                    visitor.visit(open, openCount, to);
                }
            }
        }
    }
}
