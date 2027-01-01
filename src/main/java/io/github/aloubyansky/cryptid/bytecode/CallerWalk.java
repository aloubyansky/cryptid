package io.github.aloubyansky.cryptid.bytecode;

import java.lang.constant.ConstantDescs;
import java.lang.constant.MethodTypeDesc;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.Function;

import io.github.aloubyansky.cryptid.Limit;
import io.github.aloubyansky.cryptid.program.Calls;

/**
 * A walk up the callers of a method, from the parameters followed: each call site reaching a
 * method, through supertypes too, and the arguments it passes for them, which a {@link Step}
 * reads, saying which of the caller's own parameters to follow further. Each method and set of
 * parameters is visited once. A method nothing analyzed calls is a gap, located at the site
 * passing the parameters into it.
 */
final class CallerWalk {

    /** What a walk does at a caller's argument for a parameter followed. */
    interface Step {
        /**
         * Reads an argument.
         *
         * @param walk the walk, collecting hits and gaps, and walking further up
         * @param site the call site
         * @param index the index of its argument for a parameter followed
         * @return the caller's parameters to follow further, one bit per parameter index
         */
        long at(CallerWalk walk, Site site, int index);

        /**
         * A method the walk reaches that nothing analyzed calls: a gap at the site passing the
         * parameters into it.
         *
         * @param walk the walk
         * @param method the method
         * @param via the site in it passing the parameters on, {@code null} for the call asked about
         */
        default void noCallers(CallerWalk walk, String method, Site via) {
            walk.gap(Gap.Kind.UNKNOWN, method, via, walk.current.route(),
                    Set.of(AVal.Unknown.of(AVal.Cause.NO_CALLERS, method, method, -1)));
        }
    }

    private final Calls program;
    private final Function<String, List<Site>> sitesOf;
    private final Step step;
    private final Gaps gaps;
    private final LongAdder otherWays;
    private final Map<String, Reached> visited = new HashMap<>();
    /** The method and parameters whose callers are being read. */
    private Reached current;
    /** Whether what's followed is anything put into objects keeping any, see {@link #upHolder}. */
    private boolean inHolder;
    /** Whether a gap was left out there. */
    private boolean leftOut;

    /**
     * A method and parameters the walk reached.
     *
     * @param method the method
     * @param params the parameters followed
     * @param below the method it was first reached from, {@code null} for that of the call asked about
     * @param ways the ways the values come down from it, all once the walk is done; none for the
     *        method of the call asked about
     * @param routed whether the values come down as arguments all the way, the first way, so that
     *        the calls from the method are their route
     * @param route those calls; {@code null} if not {@code routed}, or for the method of the call
     *        asked about
     */
    record Reached(String method, long params, Reached below, List<Way> ways, boolean routed, Route route) {

        /** The route of a value chosen at a site calling the method, {@code null} if not known. */
        Route from(Site site) {
            return routed ? new Route(site, route) : null;
        }

        @Override
        public boolean equals(Object o) {
            return this == o;
        }

        @Override
        public int hashCode() {
            return System.identityHashCode(this);
        }
    }

    /**
     * A way values come down from a method.
     *
     * @param via the call passing them on, in the method, or, if they're {@code stored}, in the one
     *        reading the fields
     * @param to the method it calls
     * @param stored whether they're in fields stored from the method's parameters
     */
    record Way(Site via, Reached to, boolean stored) {
    }

    /** What the walk found, in the order found. */
    final List<Hit> hits = new ArrayList<>();

    /**
     * @param sitesOf the call sites reaching a method, by its declaring key, in {@link Site#ORDER}
     * @param gaps receives the gaps, or {@code null}
     * @param otherWays incremented for each other way down from a method already walked up from
     */
    CallerWalk(Calls program, Function<String, List<Site>> sitesOf, Step step, Gaps gaps, LongAdder otherWays) {
        this.program = program;
        this.sitesOf = sitesOf;
        this.step = step;
        this.gaps = gaps;
        this.otherWays = otherWays;
    }

    /** Which calls may run a method. */
    Calls program() {
        return program;
    }

    /** The method and parameters whose callers are being read. */
    Reached current() {
        return current;
    }

    /** Whether what's followed is anything put into objects keeping any, see {@link #upHolder}. */
    boolean inHolder() {
        return inHolder;
    }

    /** Adds a gap, if collected. */
    void limited(Set<Limit> limits) {
        if (gaps != null) {
            gaps.limited(limits);
        }
    }

    void gap(Gap.Kind kind, String method, Site at, Route route, Set<AVal.Unknown> causes) {
        if (inHolder) {
            leftOut = true;
        } else if (gaps != null) {
            gaps.add(kind, method, at, route, causes);
        }
    }

    /** Whether a stored parameter is of a type any object is, as those of a pair or a list's node. */
    static boolean keepsAnyObject(AVal.StoredParam p) {
        return MethodTypeDesc.ofDescriptor(p.method().substring(p.method().indexOf('('))).parameterType(p.index())
                .equals(ConstantDescs.CD_Object);
    }

    /**
     * Walks up from the parameter of a method storing it in an object that keeps any, e.g. a
     * pair, where it isn't known which one the site reads: what's put into the others has
     * nothing to do with the call asked about, so only constants are taken from there, and
     * the rest is one gap at the site, not one at each place anything unknown is put into one.
     *
     * @param p the stored parameter
     * @param via the site passing on the value read
     */
    void upHolder(AVal.StoredParam p, Site via) {
        if (inHolder) {
            upRead(p, via);
            return;
        }
        final Route route = current.from(via);
        final int before = hits.size();
        inHolder = true;
        leftOut = false;
        upRead(p, via);
        inHolder = false;
        if (leftOut) {
            gap(hits.size() > before ? Gap.Kind.OPEN : Gap.Kind.UNKNOWN, via.callerMethod(), via, route,
                    Set.of(AVal.Unknown.of(AVal.Cause.FIELD, p.method(), via.callerMethod(), via.line())));
        }
    }

    /**
     * Walks up from a method's parameters.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @param params the parameters followed, one bit per parameter index
     * @param on the class of the object the method is called on, {@code null} for any
     * @param down the calls from {@code method} down to the call asked about, {@code null} for its
     *        own method
     */
    void up(String method, long params, String on, Route down) {
        up(method, params, null, null, false, on, down);
    }

    /** Walks up from the parameter of a method storing a field read before the walk's calls, see {@link #up}. */
    void upRead(AVal.StoredParam p, Site via) {
        up(p.method(), 1L << p.index(), via, null, false, p.readOn(), null);
    }

    /**
     * Walks up from the parameters of a method storing a field the site reads and passes on,
     * where the walk is.
     *
     * @param p the parameter stored, of e.g. a constructor
     * @param via the site passing the field's value on
     */
    void upStored(AVal.StoredParam p, Site via) {
        up(p.method(), 1L << p.index(), via, current, true, p.readOn(), null);
    }

    /** Whether a method is among those walked up from to another: a recursion, not another way. */
    private static boolean walkingUpFrom(String method, Reached from) {
        for (Reached f = from; f != null; f = f.below()) {
            if (f.method().equals(method)) {
                return true;
            }
        }
        return false;
    }

    /** Whether a call's receiver is the caller's own, e.g. of {@code super(...)}, and nothing else. */
    private static boolean onItself(Site site) {
        final AVal r = site.call().receiver();
        return !site.call().isStatic() && r.mayBeThis() && !r.hasCreated() && r.params() == 0 && r.stored().isEmpty();
    }

    /** Whether a call may be on an object of a class, by the classes alone. */
    private boolean mayBeOn(Site site, String type) {
        if (site.call().isStatic()) {
            return true;
        }
        if (onItself(site)) {
            return program.mayBeBoth(type, ownerOf(site.callerMethod()));
        }
        final Set<String> types = site.call().receiverTypes();
        if (types == null) {
            return program.mayBeBoth(type, site.call().owner());
        }
        for (String t : types) {
            if (program.mayBeBoth(type, t)) {
                return true;
            }
        }
        return false;
    }

    private static String ownerOf(String method) {
        return method.substring(0, method.indexOf('.'));
    }

    /**
     * @param via the site passing the values on, {@code null} for the call asked about
     * @param below the method {@code via} calls, {@code null} if what the values are evaluated for
     *        doesn't matter
     * @param stored whether {@code via} passes on fields stored from the method's parameters
     * @param on the class of the object the method is called on, {@code null} for any
     * @param down the calls from the method down to the call asked about, where the walk begins there
     */
    private void up(String method, long params, Site via, Reached below, boolean stored, String on, Route down) {
        // a method of an unrelated class stores into another object than its own, e.g. a builder
        // into what it builds: which one its calls are on says nothing of the object read
        final String type = on != null && program.mayBeBoth(on, ownerOf(method)) ? on : null;
        // as far up the callers as values are passed on: each method and parameter set once
        final String key = method + (inHolder ? "#any#" : "#") + params + (type == null ? "" : "#" + type);
        final Reached known = visited.get(key);
        if (known != null) {
            if (!walkingUpFrom(method, below)) {
                otherWays.increment();
            }
            if (below != null) {
                known.ways().add(new Way(via, below, stored));
            }
            return;
        }
        final boolean routed = via == null || !stored && below != null && below.routed();
        final Reached reached = new Reached(method, params, below, new ArrayList<>(1), routed,
                via == null ? down : routed ? below.from(via) : null);
        if (below != null) {
            reached.ways().add(new Way(via, below, stored));
        }
        visited.put(key, reached);
        final List<Site> sites = new ArrayList<>();
        for (String source : program.named(method)) {
            for (Site s : sitesOf.apply(source)) {
                // the method calling a supertype's declaration of itself, super.m(...), reaches
                // that declaration, not the method
                if ((source.equals(method) || !s.callerMethod().equals(method))
                        && program.mayRun(s.call().receiverTypes(), method)
                        && (type == null || mayBeOn(s, type))) {
                    sites.add(s);
                }
            }
        }
        if (sites.isEmpty()) {
            // called from outside the analyzed code: chosen there
            current = reached;
            step.noCallers(this, method, via);
        }
        for (Site site : sites) {
            long callerParams = 0;
            for (int p = 0; p < site.args().length && p < AVal.MAX_PARAMS; p++) {
                final Arg a = site.args()[p];
                if (a != null && (params & (1L << p)) != 0) {
                    current = reached;
                    callerParams |= step.at(this, site, p);
                }
            }
            if (callerParams != 0) {
                // a constructor calling another, or a setter, on the same object
                up(site.callerMethod(), callerParams, site, reached, false,
                        type != null && onItself(site) ? type : null, null);
            }
        }
    }
}
