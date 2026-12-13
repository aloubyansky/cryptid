package io.github.aloubyansky.cryptid.bytecode;

import java.util.Arrays;
import java.util.List;
import java.util.Map;

import io.smallrye.classfile.CodeElement;
import io.smallrye.classfile.Label;
import io.smallrye.classfile.Opcode;
import io.smallrye.classfile.instruction.BranchInstruction;
import io.smallrye.classfile.instruction.DiscontinuedInstruction;
import io.smallrye.classfile.instruction.LookupSwitchInstruction;
import io.smallrye.classfile.instruction.ReturnInstruction;
import io.smallrye.classfile.instruction.SwitchCase;
import io.smallrye.classfile.instruction.TableSwitchInstruction;
import io.smallrye.classfile.instruction.ThrowInstruction;

/**
 * Immediate post-dominators of a method's code elements: for an element, the nearest element every
 * path from it to a normal return passes through. For a branch, that's where its sides meet again.
 *
 * <p>
 * Only paths ending in a return count: a path that throws doesn't reach the exit, so a check
 * throwing on one side, e.g. {@code if (alg == null) throw ...}, meets the other side at once.
 * Exception handlers' edges don't count either: a handler isn't a side of a branch.
 */
final class PostDominators {

    /** No immediate post-dominator: the element doesn't reach a return. */
    static final int NONE = -1;

    private PostDominators() {
    }

    /**
     * Computes the immediate post-dominators, by Cooper, Harvey and Kennedy's iteration over the
     * reverse control flow graph from a virtual exit, {@code elements.size()}, which every return
     * goes to.
     *
     * @param elements the method's code elements
     * @param labels each label's element index
     * @return per element index, the index of its immediate post-dominator, {@code
     *     elements.size()} for the exit, or {@link #NONE}
     */
    static int[] immediate(List<CodeElement> elements, Map<Label, Integer> labels) {
        final int n = elements.size();
        final int exit = n;
        final int[][] successors = new int[n][];
        final int[] predecessorCount = new int[n + 1];
        for (int i = 0; i < n; i++) {
            successors[i] = successors(elements, labels, i);
            for (int s : successors[i]) {
                predecessorCount[s]++;
            }
        }
        // forward predecessors: the reverse graph's successors
        final int[][] predecessors = new int[n + 1][];
        for (int v = 0; v <= n; v++) {
            predecessors[v] = new int[predecessorCount[v]];
        }
        final int[] fill = new int[n + 1];
        for (int i = 0; i < n; i++) {
            for (int s : successors[i]) {
                predecessors[s][fill[s]++] = i;
            }
        }

        // postorder of the reverse graph from the exit, iteratively
        final int[] order = new int[n + 1];
        final int[] number = new int[n + 1];
        Arrays.fill(number, -1);
        final int[] stack = new int[n + 1];
        final int[] next = new int[n + 1];
        final boolean[] seen = new boolean[n + 1];
        int count = 0;
        int top = 0;
        stack[top++] = exit;
        seen[exit] = true;
        while (top > 0) {
            final int v = stack[top - 1];
            if (next[v] < predecessors[v].length) {
                final int u = predecessors[v][next[v]++];
                if (!seen[u]) {
                    seen[u] = true;
                    stack[top++] = u;
                }
            } else {
                top--;
                number[v] = count;
                order[count++] = v;
            }
        }

        final int[] ipdom = new int[n + 1];
        Arrays.fill(ipdom, NONE);
        ipdom[exit] = exit;
        boolean changed = true;
        while (changed) {
            changed = false;
            // reverse postorder, the exit first
            for (int k = count - 2; k >= 0; k--) {
                final int v = order[k];
                int idom = NONE;
                for (int s : successors[v]) {
                    if (ipdom[s] == NONE) {
                        continue;
                    }
                    idom = idom == NONE ? s : intersect(s, idom, ipdom, number);
                }
                if (idom != NONE && ipdom[v] != idom) {
                    ipdom[v] = idom;
                    changed = true;
                }
            }
        }
        return Arrays.copyOf(ipdom, n);
    }

    private static int intersect(int a, int b, int[] ipdom, int[] number) {
        while (a != b) {
            while (number[a] < number[b]) {
                a = ipdom[a];
            }
            while (number[b] < number[a]) {
                b = ipdom[b];
            }
        }
        return a;
    }

    /** The elements control may go to from one, without exceptions; the exit for a return. */
    private static int[] successors(List<CodeElement> elements, Map<Label, Integer> labels, int i) {
        final CodeElement el = elements.get(i);
        final int n = elements.size();
        if (el instanceof BranchInstruction bi) {
            final int target = labels.get(bi.target());
            return bi.opcode() == Opcode.GOTO || bi.opcode() == Opcode.GOTO_W || i + 1 >= n ? new int[] { target }
                    : new int[] { i + 1, target };
        }
        if (el instanceof LookupSwitchInstruction ls) {
            return targets(labels, ls.defaultTarget(), ls.cases());
        }
        if (el instanceof TableSwitchInstruction ts) {
            return targets(labels, ts.defaultTarget(), ts.cases());
        }
        if (el instanceof ReturnInstruction) {
            return new int[] { n };
        }
        if (el instanceof ThrowInstruction || el instanceof DiscontinuedInstruction || i + 1 >= n) {
            return new int[0];
        }
        return new int[] { i + 1 };
    }

    private static int[] targets(Map<Label, Integer> labels, Label defaultTarget, List<SwitchCase> cases) {
        final int[] t = new int[cases.size() + 1];
        t[0] = labels.get(defaultTarget);
        for (int c = 0; c < cases.size(); c++) {
            t[c + 1] = labels.get(cases.get(c).target());
        }
        return t;
    }
}
