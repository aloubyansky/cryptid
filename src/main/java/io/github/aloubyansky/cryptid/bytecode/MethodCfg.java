package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

import io.smallrye.classfile.CodeElement;
import io.smallrye.classfile.Instruction;
import io.smallrye.classfile.Label;
import io.smallrye.classfile.Opcode;
import io.smallrye.classfile.instruction.BranchInstruction;
import io.smallrye.classfile.instruction.LabelTarget;
import io.smallrye.classfile.instruction.LookupSwitchInstruction;
import io.smallrye.classfile.instruction.ReturnInstruction;
import io.smallrye.classfile.instruction.SwitchCase;
import io.smallrye.classfile.instruction.TableSwitchInstruction;
import io.smallrye.classfile.instruction.ThrowInstruction;

/**
 * Control-flow post-passes over a method's {@link CodeElement} sequence:
 *
 * <ul>
 * <li>{@link #followedBy}: for calls matching a predicate whose signature appears more than once
 * in a method, records which other calls of the same signature may execute after them along
 * control-flow paths (branches, switches, fall-through and exception handlers).
 * <li>{@link #guards}: for each {@code if} branching on {@code String.equals}, records which calls
 * are unreachable from method entry without a specific outcome of that test.
 * </ul>
 *
 * <p>
 * Uses compact primitive {@code int[][]} adjacency tables and {@code int[]} worklists to avoid
 * boxing during reachability walks.
 */
final class MethodCfg {

    /** Methods with more tests than this get no guards: generated dispatch, not registrations. */
    private static final int MAX_TESTS = 64;
    private static final int[] EMPTY = new int[0];

    private MethodCfg() {
    }

    /**
     * Records which calls with the same signature may run after each other over the method's
     * control flow (branches, switches, fall-through and exception handlers; returns and throws
     * end a path). Only runs when at least one matching signature is called more than once.
     *
     * @param elements the method's code elements
     * @param labels label -> element index
     * @param handlers exception handler ranges {@code [start, end, handler]}
     * @param calls interpreted call sites by element index
     * @param orderOf which calls to record execution order for
     */
    static void followedBy(List<CodeElement> elements, Map<Label, Integer> labels, List<int[]> handlers,
            Map<Integer, CallSite> calls, Predicate<CallSite> orderOf) {
        final Map<String, List<Integer>> bySignature = new HashMap<>();
        boolean anyRepeated = false;
        for (Map.Entry<Integer, CallSite> entry : calls.entrySet()) {
            final CallSite cs = entry.getValue();
            if (orderOf.test(cs)) {
                final List<Integer> list = bySignature.computeIfAbsent(cs.signature(), k -> new ArrayList<>(2));
                list.add(entry.getKey());
                if (list.size() == 2) {
                    anyRepeated = true;
                }
            }
        }
        if (!anyRepeated) {
            return;
        }
        final int n = elements.size();
        // element index -> bit index in reach[], or -1 if not an interesting call
        final int[] bitOf = new int[n];
        Arrays.fill(bitOf, -1);
        int bitCount = 0;
        for (List<Integer> list : bySignature.values()) {
            if (list.size() > 1) {
                for (int idx : list) {
                    bitOf[idx] = bitCount++;
                }
            }
        }
        final int[][] successors = successors(elements, labels, handlers);
        final int[][] predecessors = predecessors(successors, n);

        // reach[e]: the interesting calls that may run after element e, computed backwards to a fixpoint
        final BitSet[] reach = new BitSet[n];
        for (int e = 0; e < n; e++) {
            reach[e] = new BitSet(bitCount);
        }
        final int[] work = new int[n];
        int head = 0;
        int tail = 0;
        int size = 0;
        for (int e = n - 1; e >= 0; e--) {
            work[tail] = e;
            tail = (tail + 1) % n;
            size++;
        }
        final BitSet queued = new BitSet(n);
        queued.set(0, n);
        final BitSet scratch = new BitSet(bitCount);
        while (size > 0) {
            final int e = work[head];
            head = (head + 1) % n;
            size--;
            queued.clear(e);
            scratch.clear();
            for (int t : successors[e]) {
                scratch.or(reach[t]);
                final int b = bitOf[t];
                if (b >= 0) {
                    scratch.set(b);
                }
            }
            if (!scratch.equals(reach[e])) {
                reach[e].clear();
                reach[e].or(scratch);
                for (int p : predecessors[e]) {
                    if (!queued.get(p)) {
                        queued.set(p);
                        work[tail] = p;
                        tail = (tail + 1) % n;
                        size++;
                    }
                }
            }
        }
        for (List<Integer> same : bySignature.values()) {
            if (same.size() < 2) {
                continue;
            }
            for (int from : same) {
                final Set<Integer> after = new HashSet<>();
                final BitSet r = reach[from];
                for (int to : same) {
                    if (r.get(bitOf[to])) {
                        after.add(calls.get(to).id);
                    }
                }
                calls.get(from).followedBy = Set.copyOf(after);
            }
        }
    }

    /**
     * Records the guards of the method's calls: for each {@code if} on the result of {@code
     * String.equals}, the calls no path reaches without one of its outcomes, i.e. those
     * unreachable from the method's entry once that outcome's edge is cut.
     *
     * @param elements the method's code elements
     * @param labels label -> element index
     * @param handlers exception handler ranges {@code [start, end, handler]}
     * @param calls interpreted call sites by element index
     */
    static void guards(List<CodeElement> elements, Map<Label, Integer> labels, List<int[]> handlers,
            Map<Integer, CallSite> calls) {
        // a test: an IFEQ or IFNE on what String.equals just returned
        final List<int[]> tests = new ArrayList<>();
        final int n = elements.size();
        for (int i = 0; i < n; i++) {
            if (elements.get(i) instanceof BranchInstruction bi
                    && (bi.opcode() == Opcode.IFEQ || bi.opcode() == Opcode.IFNE)) {
                final CallSite test = calls.get(previousInstructionIndex(elements, i));
                if (test != null && test.owner.equals("java/lang/String") && test.name.equals("equals")
                        && test.descriptor.equals("(Ljava/lang/Object;)Z")) {
                    tests.add(new int[] { i, test.id });
                }
            }
        }
        if (tests.isEmpty() || tests.size() > MAX_TESTS) {
            return;
        }
        final int[][] successors = successors(elements, labels, handlers);
        final int[] work = new int[n];
        final BitSet reached = new BitSet(n);
        final Map<Integer, Map<Integer, Boolean>> result = new HashMap<>();
        for (int[] t : tests) {
            final int at = t[0];
            final BranchInstruction bi = (BranchInstruction) elements.get(at);
            final int target = labels.get(bi.target());
            // IFEQ jumps when equals gave false, IFNE when it gave true
            final int whenTrue = bi.opcode() == Opcode.IFNE ? target : at + 1;
            final int whenFalse = bi.opcode() == Opcode.IFNE ? at + 1 : target;
            if (whenTrue == whenFalse) {
                continue;
            }
            recordGuardsForOutcome(successors, work, reached, calls, result, at, whenTrue, t[1], true);
            recordGuardsForOutcome(successors, work, reached, calls, result, at, whenFalse, t[1], false);
        }
        result.forEach((i, g) -> calls.get(i).guards = Map.copyOf(g));
    }

    private static void recordGuardsForOutcome(int[][] successors, int[] work, BitSet reached,
            Map<Integer, CallSite> calls, Map<Integer, Map<Integer, Boolean>> result,
            int at, int cutTarget, int testId, boolean outcome) {
        // cutting this outcome's edge: what's no longer reached needs this outcome
        reach(successors, at, cutTarget, work, reached);
        for (Integer callIndex : calls.keySet()) {
            if (!reached.get(callIndex)) {
                result.computeIfAbsent(callIndex, k -> new HashMap<>()).put(testId, outcome);
            }
        }
    }

    /** Marks in {@code reached} the elements reachable from entry 0 without the edge {@code from -> to}. */
    private static void reach(int[][] successors, int from, int to, int[] work, BitSet reached) {
        reached.clear();
        int head = 0;
        int tail = 0;
        reached.set(0);
        work[tail++] = 0;
        while (head < tail) {
            final int e = work[head++];
            for (int s : successors[e]) {
                if (!(e == from && s == to) && !reached.get(s)) {
                    reached.set(s);
                    work[tail++] = s;
                }
            }
        }
    }

    /**
     * The index of the instruction before an element, skipping line numbers; -1 at a label or the
     * start.
     *
     * @param elements the method's code elements
     * @param i the element index
     * @return the previous instruction's index, or {@code -1}
     */
    static int previousInstructionIndex(List<CodeElement> elements, int i) {
        for (int j = i - 1; j >= 0; j--) {
            final CodeElement el = elements.get(j);
            if (el instanceof LabelTarget) {
                return -1;
            }
            if (el instanceof Instruction) {
                return j;
            }
        }
        return -1;
    }

    /** Builds the successor adjacency table for all elements, keeping only valid indices in {@code [0, n)}. */
    private static int[][] successors(List<CodeElement> elements, Map<Label, Integer> labels, List<int[]> handlers) {
        final int n = elements.size();
        final int[][] result = new int[n][];
        int[] buf = new int[8];
        for (int i = 0; i < n; i++) {
            int len = 0;
            final CodeElement el = elements.get(i);
            for (int[] h : handlers) {
                if (i >= h[0] && i < h[1]) {
                    final int t = h[2];
                    if (t >= 0 && t < n) {
                        if (len == buf.length) {
                            buf = Arrays.copyOf(buf, buf.length * 2);
                        }
                        buf[len++] = t;
                    }
                }
            }
            if (el instanceof BranchInstruction bi) {
                len = addTarget(buf, len, labels.get(bi.target()), n);
                if (len > buf.length) {
                    buf = Arrays.copyOf(buf, buf.length * 2);
                    len = addTarget(buf, len - 1, labels.get(bi.target()), n);
                }
                if (bi.opcode() != Opcode.GOTO && bi.opcode() != Opcode.GOTO_W && i + 1 < n) {
                    if (len == buf.length) {
                        buf = Arrays.copyOf(buf, buf.length * 2);
                    }
                    buf[len++] = i + 1;
                }
            } else if (el instanceof LookupSwitchInstruction ls) {
                final int need = len + 1 + ls.cases().size();
                if (need > buf.length) {
                    buf = Arrays.copyOf(buf, Math.max(need, buf.length * 2));
                }
                len = addTarget(buf, len, labels.get(ls.defaultTarget()), n);
                for (SwitchCase c : ls.cases()) {
                    len = addTarget(buf, len, labels.get(c.target()), n);
                }
            } else if (el instanceof TableSwitchInstruction ts) {
                final int need = len + 1 + ts.cases().size();
                if (need > buf.length) {
                    buf = Arrays.copyOf(buf, Math.max(need, buf.length * 2));
                }
                len = addTarget(buf, len, labels.get(ts.defaultTarget()), n);
                for (SwitchCase c : ts.cases()) {
                    len = addTarget(buf, len, labels.get(c.target()), n);
                }
            } else if (!(el instanceof ReturnInstruction) && !(el instanceof ThrowInstruction) && i + 1 < n) {
                if (len == buf.length) {
                    buf = Arrays.copyOf(buf, buf.length * 2);
                }
                buf[len++] = i + 1;
            }
            result[i] = len == 0 ? EMPTY : Arrays.copyOf(buf, len);
        }
        return result;
    }

    private static int addTarget(int[] buf, int len, Integer target, int n) {
        if (target != null && target >= 0 && target < n) {
            if (len < buf.length) {
                buf[len] = target;
            }
            return len + 1;
        }
        return len;
    }

    /** Builds the predecessor adjacency table by inverting {@code successors}. */
    private static int[][] predecessors(int[][] successors, int n) {
        final int[] counts = new int[n];
        for (int e = 0; e < n; e++) {
            for (int t : successors[e]) {
                counts[t]++;
            }
        }
        final int[][] pred = new int[n][];
        for (int e = 0; e < n; e++) {
            pred[e] = counts[e] == 0 ? EMPTY : new int[counts[e]];
        }
        Arrays.fill(counts, 0);
        for (int e = 0; e < n; e++) {
            for (int t : successors[e]) {
                pred[t][counts[t]++] = e;
            }
        }
        return pred;
    }
}
