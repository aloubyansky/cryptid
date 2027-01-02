package io.github.aloubyansky.cryptid.detection;

import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import io.github.aloubyansky.cryptid.bytecode.AVal;
import io.github.aloubyansky.cryptid.bytecode.CallChain;
import io.github.aloubyansky.cryptid.bytecode.CallSite;
import io.github.aloubyansky.cryptid.detection.CryptoCallIndex.CryptoApiCall;
import io.github.aloubyansky.cryptid.detection.CryptoCallIndex.Reached;
import io.github.aloubyansky.cryptid.detection.CryptoObject.Link;
import io.github.aloubyansky.cryptid.detection.CryptoObject.LinkKind;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.ApiSpec;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.Arg;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.ObjectKind;

/**
 * Builds findings as graphs of crypto objects from the calls a {@link CryptoCallIndex} relates
 * to each other.
 *
 * <p>
 * A finding isn't split by the values its calls may have. It is by the callers passing the values
 * of the call creating its root object: what one caller passes belongs together, e.g. a name and
 * the key it then initializes the cipher with.
 */
final class FindingBuilder {

    /** What the arguments of calls may be. */
    @FunctionalInterface
    interface Arguments {
        /**
         * The values of an argument.
         *
         * @param call the call
         * @param arg the argument's spec, with a value
         * @param at where the call is
         * @return its values
         */
        ArgumentValues of(CryptoApiCall call, Arg arg, DetectionSite at);
    }

    /**
     * An argument's values.
     *
     * @param local those chosen in the call's method, and the rows of a table looked up there
     * @param fromCallers those callers pass
     * @param forOthers the rows of a table looked up by a key passed in, where some callers' keys are known and
     *        {@code fromCallers} has what these pick: what it may be for the other callers
     */
    record ArgumentValues(List<CryptoEvent.Value> local, List<CallerValue> fromCallers,
            List<CryptoEvent.Value> forOthers) {
    }

    /**
     * A value a caller passes.
     *
     * @param caller the call passing it
     * @param chain the calls it came down through, {@code null} if not known
     * @param value the value, located there, or where its row is made if the caller looks it up in a table
     */
    record CallerValue(CallSite caller, CallChain chain, CryptoEvent.Value value) {
    }

    private final CryptoCallIndex callIndex;
    private final Arguments arguments;

    /**
     * Creates a builder.
     *
     * @param callIndex the calls of crypto objects
     * @param arguments the values of the calls' arguments
     */
    FindingBuilder(CryptoCallIndex callIndex, Arguments arguments) {
        this.callIndex = callIndex;
        this.arguments = arguments;
    }

    /**
     * The findings of a call reported on its own.
     *
     * @param root the call
     * @return one finding, or one for each caller passing values of the call
     */
    List<Finding> build(CryptoApiCall root) {
        final Values values = new Values();
        // with the first chain known of a value it passes
        final Map<CallSite, CallChain> callers = new LinkedHashMap<>();
        // the values they pass for parameters of the call's method, a helper's
        final Set<Object> passed = new HashSet<>();
        final DetectionSite at = site(root);
        final List<Arg> args = root.spec().args();
        boolean others = false;
        for (int i = 0; i < args.size(); i++) {
            if (args.get(i).value() != null && args.get(i).index() < root.site().args().length) {
                final AVal arg = root.site().args()[args.get(i).index()];
                final boolean parameter = arg.params() != 0 && arg.stored().isEmpty();
                final ArgumentValues v = values.of(root, i, at);
                others |= !v.forOthers().isEmpty();
                for (CallerValue p : v.fromCallers()) {
                    if (parameter) {
                        passed.add(p.value().constant());
                    }
                    if (callers.get(p.caller()) == null) {
                        callers.put(p.caller(), p.chain());
                    }
                }
            }
        }
        if (callers.isEmpty()) {
            return List.of(new One(null, values).build(root, CallChain.ROOT, false));
        }
        final List<Finding> result = new ArrayList<>(callers.size());
        // the object as the caller receives it, also through others passing the value on: without the
        // calls between them, it would be followed to all callers, mixing their objects
        // without a chain, the helper's caller read its value from a field: which caller did isn't known
        final boolean several = passed.size() > 1;
        callers.forEach((caller, chain) -> result
                .add(new One(caller, values).build(root, chain == null ? CallChain.ROOT : chain, several && chain == null)));
        if (others) {
            // Must be one of its own: what other callers do with any row, e.g. decrypt, isn't in those of the ones
            // picking one
            result.add(new One(null, values).build(root, CallChain.ROOT, false));
        }
        return result;
    }

    private static DetectionSite site(CryptoApiCall call) {
        return DetectionSite.of(call.site(), call.call().artifact());
    }

    /**
     * The values of arguments, found once for all findings of a call: they're the same for each
     * caller, and following them up from all callers for every one of many is most of the work.
     * Not kept longer, as they may lack what isn't interpreted yet.
     */
    private final class Values {
        private final Map<CryptoApiCall, ArgumentValues[]> found = new IdentityHashMap<>();

        /**
         * The values of an argument.
         *
         * @param call the call
         * @param i the position of the argument's spec among the call's
         * @param at where the call is
         * @return its values
         */
        ArgumentValues of(CryptoApiCall call, int i, DetectionSite at) {
            final List<Arg> args = call.spec().args();
            final ArgumentValues[] known = found.computeIfAbsent(call, k -> new ArgumentValues[args.size()]);
            if (known[i] == null) {
                known[i] = arguments.of(call, args.get(i), at);
            }
            return known[i];
        }
    }

    /** One finding being built. */
    private final class One {
        /** The caller whose values it is for, or {@code null}. */
        private final CallSite caller;
        private final Values values;
        private final Map<ObjectId, CryptoObject> objects = new LinkedHashMap<>();
        /** Object -> what it made of the finding's objects, where it was reached from those. */
        private final Map<ObjectId, List<Link>> made = new LinkedHashMap<>();

        /** Whether an object is followed no further than the limit, so that some of what's done with it may be missing. */
        private boolean limited;

        One(CallSite caller, Values values) {
            this.caller = caller;
            this.values = values;
        }

        Finding build(CryptoApiCall root, CallChain path, boolean shared) {
            final ObjectId id;
            if (root.site().created() < 0) {
                // no site creates an object here: a constructor calling another on the object being
                // constructed, e.g. SHA3Digest its super KeccakDigest's; or a call configuring an object
                // no specified API creates, e.g. a server socket's protocols, which are what's reported
                final ObjectKind kind = root.spec().creates() == null ? ObjectKind.PROTOCOL : root.spec().creates();
                id = ObjectId.in(root, root.site().id(), path);
                final List<CryptoEvent> events = new ArrayList<>(1);
                final List<Link> links = new ArrayList<>(1);
                objects.put(id, null);
                event(new Reached(root, path), false, events, links);
                objects.put(id, new CryptoObject(id, kind, null, List.copyOf(events), List.copyOf(links)));
            } else {
                id = ObjectId.in(root, root.site().created(), path);
                add(id, true, false);
            }
            made.forEach((maker, links) -> objects.computeIfPresent(maker, (k, o) -> {
                final Set<Link> all = new LinkedHashSet<>(o.links());
                all.addAll(links);
                return new CryptoObject(k, o.kind(), o.type(), o.events(), List.copyOf(all));
            }));
            return new Finding(id, Collections.unmodifiableMap(objects), shared, limited);
        }

        /**
         * Adds an object with those linked to it, unless it's there: objects may link each other in
         * cycles. With it comes the object that made it, which may say what this one doesn't, e.g. a
         * generator its key's size; not what else that one made, which is no part of this finding.
         *
         * @param id the object
         * @param root whether it's the object to report, with all it makes
         * @param makerKnown whether it was reached from the object that made it
         */
        private void add(ObjectId id, boolean root, boolean makerKnown) {
            if (objects.containsKey(id)) {
                return;
            }
            // its place, in the order reached
            objects.put(id, null);
            final List<CryptoEvent> events = new ArrayList<>();
            final List<Link> links = new ArrayList<>();
            final List<Reached> later = new ArrayList<>();
            ApiSpec creation = null;
            DetectionSite created = null;
            final CryptoCallIndex.CallsOn found = callIndex.calls(id);
            limited |= found.limited();
            final List<Reached> calls = found.calls();
            for (Reached r : calls) {
                final CryptoApiCall c = r.call();
                if (c.spec().creates() == null || id.createdBy(c)) {
                    if (c.spec().creates() == null) {
                        later.add(r);
                        continue;
                    }
                    if (creation == null) {
                        creation = c.spec();
                        created = site(c);
                    }
                    event(r, false, events, links);
                    if (!makerKnown) {
                        maker(r, id);
                    }
                } else {
                    // called on this object to create another: the call is the other's creation
                    later.add(r);
                }
            }
            for (Reached r : later) {
                if (r.call().spec().creates() == null) {
                    event(r, again(r, calls), events, links);
                } else if (root && r.call().site().created() >= 0) {
                    final ObjectId made = ObjectId.in(r.call(), r.call().site().created(), r.path());
                    add(made, false, true);
                    links.add(new Link(LinkKind.MAKES, List.of(made), site(r.call()), -1));
                }
            }
            if (creation != null) {
                products(id, creation, created, links);
            }
            objects.put(id, new CryptoObject(id, creation == null ? null : creation.creates(), null, List.copyOf(events),
                    List.copyOf(links)));
        }

        /** The objects a value of a call may be. */
        private List<ObjectId> objects(Reached at, AVal value) {
            final CryptoCallIndex.Objects found = callIndex.objects(at.call(), value, at.path());
            limited |= found.limited();
            return found.ids();
        }

        /** Adds the object a call making another is made on, e.g. {@code generateKey}'s generator, linked to the other. */
        private void maker(Reached creation, ObjectId product) {
            final CallSite cs = creation.call().site();
            if (cs.isStatic()) {
                return;
            }
            for (ObjectId by : objects(creation, cs.receiver())) {
                // a constructor's receiver is the object itself
                if (!by.equals(product)) {
                    add(by, false, false);
                    made.computeIfAbsent(by, k -> new ArrayList<>(1))
                            .add(new Link(LinkKind.MAKES, List.of(product), site(creation.call()), -1));
                }
            }
        }

        /** What comes with an object without a call of its own: a key pair generator's keys, the IV parameters hold. */
        private void products(ObjectId id, ApiSpec creation, DetectionSite at, List<Link> links) {
            int n = 0;
            for (String key : creation.keys()) {
                links.add(product(id.product(++n), ObjectKind.KEY, key, LinkKind.MAKES, at));
            }
            if (creation.material() != null && creation.creates() != ObjectKind.MATERIAL) {
                links.add(product(id.product(++n), ObjectKind.MATERIAL, creation.material(), LinkKind.USES, at));
            }
        }

        private Link product(ObjectId id, ObjectKind kind, String type, LinkKind link, DetectionSite at) {
            objects.put(id, new CryptoObject(id, kind, type, List.of(), List.of()));
            return new Link(link, List.of(id), at, -1);
        }

        /** Whether another call of the API on the same object runs before or after a call; branches' are alternatives. */
        private static boolean again(Reached r, List<Reached> calls) {
            final CallSite cs = r.call().site();
            for (Reached other : calls) {
                final CallSite o = other.call().site();
                if (o != cs && other.call().spec() == r.call().spec() && o.method().equals(cs.method()) && o.ordered(cs)) {
                    return true;
                }
            }
            return false;
        }

        /** Adds a call to the events of its object, with the objects its arguments link. */
        private void event(Reached r, boolean again, List<CryptoEvent> events, List<Link> links) {
            final CryptoApiCall c = r.call();
            final CallSite cs = c.site();
            final DetectionSite at = site(c);
            Map<Integer, List<CryptoEvent.Value>> stated = Map.of();
            final List<Arg> args = c.spec().args();
            for (int i = 0; i < args.size(); i++) {
                final Arg arg = args.get(i);
                if (arg.index() >= cs.args().length) {
                    continue;
                }
                if (arg.value() != null) {
                    final List<CryptoEvent.Value> own = own(values.of(c, i, at), r.path());
                    if (!own.isEmpty()) {
                        if (stated.isEmpty()) {
                            stated = new TreeMap<>();
                        }
                        stated.put(arg.index(), own);
                    }
                }
                if (arg.link()) {
                    link(r, arg.index(), at, links);
                }
            }
            // a helper's call is found for each of its callers: those giving it the same say nothing new
            final CryptoEvent event = new CryptoEvent(c.spec(), at, stated, again);
            if (!events.contains(event)) {
                events.add(event);
            }
        }

        /**
         * An argument's values: those of its method, and those passed by this finding's caller or a call
         * between it and the argument's, e.g. it chose the algorithm and a helper it calls the mode; or
         * all callers', as alternatives, where none of these passes one. Where callers pick rows of a
         * table and none of them is this finding's, any row.
         */
        private List<CryptoEvent.Value> own(ArgumentValues v, CallChain path) {
            if (v.fromCallers().isEmpty()) {
                return v.local();
            }
            final List<CryptoEvent.Value> own = new ArrayList<>(v.local());
            final int local = own.size();
            for (CallerValue p : v.fromCallers()) {
                if (caller == p.caller() || path.contains(p.caller())) {
                    own.add(p.value());
                }
            }
            if (own.size() == local && !v.forOthers().isEmpty()) {
                own.addAll(v.forOthers());
            } else if (own.size() == local) {
                for (CallerValue p : v.fromCallers()) {
                    own.add(p.value());
                }
            }
            return own;
        }

        /** Links the objects an argument may be, together where they're the same to this one. */
        private void link(Reached r, int index, DetectionSite at, List<Link> links) {
            final CallSite cs = r.call().site();
            final Map<LinkKind, List<ObjectId>> byKind = new EnumMap<>(LinkKind.class);
            for (ObjectId to : objects(r, cs.args()[index])) {
                add(to, false, false);
                byKind.computeIfAbsent(kind(callIndex.creates(to)), k -> new ArrayList<>(1)).add(to);
            }
            byKind.forEach((kind, to) -> links.add(new Link(kind, List.copyOf(to), at, index)));
        }

        /** What an object given as an argument is to the one it's given to, by what it is itself. */
        private static LinkKind kind(ObjectKind given) {
            if (given == null) {
                return LinkKind.DESCRIBED_BY;
            }
            return switch (given) {
                case ALGORITHM -> LinkKind.PART;
                case PARAMETERS -> LinkKind.DESCRIBED_BY;
                case KEY, MATERIAL, FACTORY, PROTOCOL -> LinkKind.USES;
            };
        }
    }
}
