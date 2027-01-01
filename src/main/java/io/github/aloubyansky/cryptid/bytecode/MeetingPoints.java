package io.github.aloubyansky.cryptid.bytecode;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import io.smallrye.classfile.CodeElement;
import io.smallrye.classfile.Label;

/**
 * Where the sides of a method's branches on parameters meet, and which parameters the branches
 * meeting at each point depend on: constants that differ between the sides are selected by
 * those parameters there, e.g. {@code switch (jws) { case "RS256": return "SHA256withRSA"; ...
 * }}, while a check deciding only whether code runs selects nothing.
 */
final class MeetingPoints {
    private final List<CodeElement> elements;
    private final Map<Label, Integer> labels;
    /** Branch -> the parameters its condition depends on, as interpreted so far. */
    private Map<Integer, Long> branches;
    /**
     * Computed when values with different constants first meet, which is rare: until then, no
     * meeting point matters.
     */
    private int[] ipdom;
    /** Meeting point, {@code elements.size()} for the exit -> the parameters of its branches. */
    private Map<Integer, Long> meeting;
    private final LimitMeter limits;
    private Frame[] frames;
    private boolean returnsSeen;
    private boolean grewLate;
    /** Whether different constants met before any branch on parameters was seen, e.g. in a loop. */
    private boolean metBeforeBranches;

    MeetingPoints(List<CodeElement> elements, Map<Label, Integer> labels, LimitMeter limits) {
        this.elements = elements;
        this.labels = labels;
        this.limits = limits;
    }

    /** Starts a pass over the code, with the frames it fills. */
    void start(Frame[] frames) {
        this.frames = frames;
        returnsSeen = false;
        grewLate = false;
    }

    /** A branch whose condition depends on parameters, a bit each. */
    void branchOn(int index, long parameters) {
        if (parameters == 0) {
            return;
        }
        if (branches == null) {
            branches = new HashMap<>();
        }
        final long prev = branches.getOrDefault(index, 0L);
        if ((prev | parameters) != prev) {
            branches.put(index, prev | parameters);
            if (ipdom != null) {
                meetAt(index, parameters);
            }
        }
    }

    private void meetAt(int branch, long dependsOn) {
        final int join = ipdom[branch];
        if (join == PostDominators.NONE) {
            return;
        }
        final long prev = meeting.getOrDefault(join, 0L);
        if ((prev | dependsOn) != prev) {
            meeting.put(join, prev | dependsOn);
            grewLate |= join == elements.size() ? returnsSeen : frames[join] != null;
        }
    }

    private long at(int index) {
        if (branches == null) {
            return 0;
        }
        if (ipdom == null) {
            ipdom = PostDominators.immediate(elements, labels);
            meeting = new HashMap<>();
            branches.forEach(this::meetAt);
            grewLate = metBeforeBranches && grewLate;
        }
        return meeting.getOrDefault(index, 0L);
    }

    /** Whether a point's parameters were found only after values had met there in this pass. */
    boolean needsAnotherPass() {
        return grewLate;
    }

    /**
     * What two values are where they meet: selected by the parameters of the branches meeting there, if what's known of
     * them differs: constants, parameters passed on or put into it, or what fields hold.
     */
    AVal meet(AVal met, AVal arriving, int at) {
        final AVal merged = met.merge(arriving, limits);
        if (!saysSomething(met) || !saysSomething(arriving) || met.consts().equals(arriving.consts())
                && met.params() == arriving.params() && met.selectors() == arriving.selectors()
                && met.stored().equals(arriving.stored())) {
            return merged;
        }
        if (branches == null) {
            metBeforeBranches = true;
            return merged;
        }
        if (at == elements.size()) {
            returnsSeen = true;
        }
        return merged.selectedBy(at(at));
    }

    private static boolean saysSomething(AVal v) {
        return !v.consts().isEmpty() || v.params() != 0 || v.selectors() != 0 || !v.stored().isEmpty();
    }

    /** What two returned values are together: the sides of a branch both returning meet at the exit. */
    AVal meetAtExit(AVal met, AVal arriving) {
        final AVal merged = meet(met, arriving, elements.size());
        returnsSeen = true;
        return merged;
    }
}
