package io.github.aloubyansky.cryptid.detection;

import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.bytecode.CallSite;
import io.github.aloubyansky.cryptid.bytecode.Callers;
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
final class FindingGraphBuilder {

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
     * @param local those chosen in the call's method
     * @param fromCallers those callers pass
     */
    record ArgumentValues(List<CryptoEvent.Value> local, List<CallerValue> fromCallers) {
    }

    /**
     * A value a caller passes.
     *
     * @param caller the call passing it
     * @param value the value, located there
     */
    record CallerValue(Caller caller, CryptoEvent.Value value) {
    }

    /** A call passing values, identified by its place: a {@link Callers.Site} holds arrays. */
    record Caller(String method, ArtifactCoordinates artifact, int line, String signature, int index) {

        static Caller of(Callers.Site s) {
            return new Caller(s.callerMethod(), s.artifact(), s.line(), s.signature(), s.index());
        }

        /** Whether a call is this one, in any interpretation of its method. */
        boolean is(CallSite call) {
            return line == call.line() && (index < 0 || index == call.index()) && method.equals(call.method())
                    && signature.equals(call.signature());
        }
    }

    private final CryptoCallIndex callIndex;
    private final Arguments arguments;
    private final ArtifactCoordinates artifact;

    /**
     * Creates a builder.
     *
     * @param callIndex the calls of crypto objects
     * @param arguments the values of the calls' arguments
     * @param artifact the artifact the index's own methods are in, or {@code null}
     */
    FindingGraphBuilder(CryptoCallIndex callIndex, Arguments arguments, ArtifactCoordinates artifact) {
        this.callIndex = callIndex;
        this.arguments = arguments;
        this.artifact = artifact;
    }

    /**
     * The findings of a call reported on its own.
     *
     * @param root the call
     * @return one finding, or one for each caller passing values of the call
     */
    List<FindingGraph> build(CryptoApiCall root) {
        final Set<Caller> callers = new LinkedHashSet<>();
        final DetectionSite at = site(root);
        for (Arg arg : root.spec().args()) {
            if (arg.value() != null && arg.index() < root.site().args().length) {
                for (CallerValue p : arguments.of(root, arg, at).fromCallers()) {
                    callers.add(p.caller());
                }
            }
        }
        if (callers.isEmpty()) {
            return List.of(new One(null).build(root, CallChain.ROOT));
        }
        final List<FindingGraph> result = new ArrayList<>(callers.size());
        for (Caller c : callers) {
            // the object as the caller receives it, also through others passing the value on: without the
            // calls between them, it would be followed to all callers, mixing their objects
            final ArtifactCoordinates in = c.artifact() == null || c.artifact().equals(artifact) ? null : c.artifact();
            final CallChain path = callIndex.chain(root.site(), (call, a) -> Objects.equals(a, in) && c.is(call))
                    .orElse(CallChain.ROOT);
            result.add(new One(c).build(root, path));
        }
        return result;
    }

    private DetectionSite site(CryptoApiCall call) {
        final ArtifactCoordinates in = callIndex.artifact(call);
        return DetectionSite.of(call.site(), in == null ? artifact : in);
    }

    /** One finding being built. */
    private final class One {
        /** The caller whose values it is for, or {@code null}. */
        private final Caller caller;
        private final Map<ObjectId, CryptoObject> objects = new LinkedHashMap<>();
        /** Object -> what it made of the finding's objects, where it was reached from those. */
        private final Map<ObjectId, List<Link>> made = new LinkedHashMap<>();

        One(Caller caller) {
            this.caller = caller;
        }

        FindingGraph build(CryptoApiCall root, CallChain path) {
            final ObjectId id;
            if (root.site().created() < 0) {
                // no site creates an object here: a constructor calling another on the object being
                // constructed, e.g. SHA3Digest its super KeccakDigest's; or a call configuring an object
                // no specified API creates, e.g. a server socket's protocols, which are what's reported
                final ObjectKind kind = root.spec().creates() == null ? ObjectKind.PROTOCOL : root.spec().creates();
                id = new ObjectId(root.method(), root.site().id(), path, 0);
                final List<CryptoEvent> events = new ArrayList<>(1);
                final List<Link> links = new ArrayList<>(1);
                objects.put(id, null);
                event(new Reached(root, path), events, links);
                objects.put(id, new CryptoObject(id, kind, null, List.copyOf(events), List.copyOf(links)));
            } else {
                id = new ObjectId(root.method(), root.site().created(), path, 0);
                add(id, true, false);
            }
            made.forEach((maker, links) -> objects.computeIfPresent(maker, (k, o) -> {
                final Set<Link> all = new LinkedHashSet<>(o.links());
                all.addAll(links);
                return new CryptoObject(k, o.kind(), o.type(), o.events(), List.copyOf(all));
            }));
            return new FindingGraph(id, Collections.unmodifiableMap(objects));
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
            for (Reached r : callIndex.calls(id)) {
                final CryptoApiCall c = r.call();
                if (c.spec().creates() == null || c.method() == id.method() && c.site().created() == id.origin()) {
                    if (c.spec().creates() == null) {
                        later.add(r);
                        continue;
                    }
                    if (creation == null) {
                        creation = c.spec();
                        created = site(c);
                    }
                    event(r, events, links);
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
                    event(r, events, links);
                } else if (root && r.call().site().created() >= 0) {
                    final ObjectId made = new ObjectId(r.call().method(), r.call().site().created(), r.path(), 0);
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

        /** Adds the object a call making another is made on, e.g. {@code generateKey}'s generator, linked to the other. */
        private void maker(Reached creation, ObjectId product) {
            final CallSite cs = creation.call().site();
            if (cs.isStatic()) {
                return;
            }
            for (ObjectId by : callIndex.objects(cs, cs.receiver(), creation.path())) {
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

        /** Adds a call to the events of its object, with the objects its arguments link. */
        private void event(Reached r, List<CryptoEvent> events, List<Link> links) {
            final CryptoApiCall c = r.call();
            final CallSite cs = c.site();
            final DetectionSite at = site(c);
            Map<Integer, List<CryptoEvent.Value>> stated = Map.of();
            for (Arg arg : c.spec().args()) {
                if (arg.index() >= cs.args().length) {
                    continue;
                }
                if (arg.value() != null) {
                    final List<CryptoEvent.Value> values = values(arguments.of(c, arg, at), r.path());
                    if (!values.isEmpty()) {
                        if (stated.isEmpty()) {
                            stated = new TreeMap<>();
                        }
                        stated.put(arg.index(), values);
                    }
                }
                if (arg.link()) {
                    link(r, arg.index(), at, links);
                }
            }
            events.add(new CryptoEvent(c.spec(), at, stated));
        }

        /**
         * An argument's values: those of its method, and those passed by this finding's caller or a call
         * between it and the argument's, e.g. it chose the algorithm and a helper it calls the mode; or
         * all callers', as alternatives, where none of these passes one.
         */
        private List<CryptoEvent.Value> values(ArgumentValues v, CallChain path) {
            if (v.fromCallers().isEmpty()) {
                return v.local();
            }
            final List<CryptoEvent.Value> own = new ArrayList<>(v.local());
            final int local = own.size();
            final List<CallSite> way = path.frames();
            for (CallerValue p : v.fromCallers()) {
                if (caller != null && caller.equals(p.caller()) || way.stream().anyMatch(p.caller()::is)) {
                    own.add(p.value());
                }
            }
            if (own.size() == local) {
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
            for (ObjectId to : callIndex.objects(cs, cs.args()[index], r.path())) {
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
