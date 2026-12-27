package io.github.aloubyansky.cryptid.detection;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;

import io.github.aloubyansky.cryptid.detection.CryptoEvent.Value;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.ApiSpec;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.Arg;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.Context;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.Factory;

/**
 * A node of the tree model building takes ({@code AssetAssembler}): the events of one specified
 * API on an object, with the nodes they lead to: further calls on the same object (children at
 * {@code -1}, e.g. {@code init} after {@code getInstance}) and those of the objects passed as
 * arguments (children at the argument's index, e.g. the creation of the key passed to {@code
 * init}). A tree rooted at an API that reports on its own is a finding.
 *
 * <p>
 * What a node says is its events', merged as sonar-cryptography's trees hold it: all calls' values
 * by argument, and the last call's action. Values and children are kept by ascending index, the
 * order model building visits them in. Mutable while {@link CryptoDetector} builds it.
 */
public final class Detection {

    /**
     * What an event's call states itself, e.g. the algorithm a constructor implements or the
     * operation mode of {@code init}.
     *
     * @param spec the action factory description from the API spec
     * @param location the call's location
     */
    public record Action(Factory spec, DetectionSite location) {
    }

    private final ApiSpec spec;
    private final Context context;
    private final String file;
    private final List<CryptoEvent> events = new ArrayList<>(1);
    /** A value the node was made for, not one of its events', by index; {@code null} for none. */
    private final Map<Integer, List<Value>> given;
    private final Map<Integer, List<Detection>> children = new TreeMap<>();

    private Detection(ApiSpec spec, Context context, String file, Map<Integer, List<Value>> given) {
        this.spec = spec;
        this.context = context;
        this.file = file;
        this.given = given;
    }

    /**
     * Starts a node.
     *
     * @param spec the API's spec
     * @param context its context here: the spec's own or a role's
     * @param file the source file of the calls, prefixed with the artifact path
     * @return the node, without events
     */
    static Detection of(ApiSpec spec, Context context, String file) {
        return new Detection(spec, context, file, null);
    }

    /**
     * A node for one value rather than for calls, with no event, so no action and no location but
     * the value's: a value moved under another argument, or one a caller passes.
     *
     * @param spec the spec of the API the value is given to
     * @param context its context here
     * @param file the source file the value is chosen in, prefixed with the artifact path
     * @param index the argument's position, or the child position it is moved under
     * @param value the value
     * @return the node
     */
    static Detection ofValue(ApiSpec spec, Context context, String file, int index, Value value) {
        return new Detection(spec, context, file, Map.of(index, List.of(value)));
    }

    /**
     * The spec of the API whose calls this node holds.
     *
     * @return the spec
     */
    ApiSpec spec() {
        return spec;
    }

    /**
     * The context, as in the specs.
     *
     * @return the node's role: its spec's context, or the role the parent gives it
     */
    public Context context() {
        return context;
    }

    /**
     * The spec's API family identifier, e.g. {@code Jca} or {@code Bc}.
     *
     * @return the library identifier
     */
    public String library() {
        return spec.library();
    }

    /**
     * The source file the event's calls are in, which translated nodes are located in.
     *
     * @return the path, prefixed with the artifact path
     */
    public String file() {
        return file;
    }

    /**
     * What the calls state themselves, e.g. the algorithm a constructor implements or the
     * operation mode of {@code init}.
     *
     * @return the action, at the last call, or empty if the API states none
     */
    public Optional<Action> action() {
        return spec.action() == null || events.isEmpty() ? Optional.empty()
                : Optional.of(new Action(spec.action(), events.get(events.size() - 1).at()));
    }

    /**
     * The model node of cryptid's own the action is, from {@link ApiSpec#model()}.
     *
     * @return the node's name, or empty if sonar-cryptography's translators model the action
     */
    public Optional<String> model() {
        return Optional.ofNullable(spec.model());
    }

    /**
     * The keys the object the event creates gives, from {@link ApiSpec#keys()}.
     *
     * @return CycloneDX material types, e.g. {@code public-key}; empty if the context says
     */
    public List<String> keys() {
        return spec.keys();
    }

    /**
     * The material type the object the event creates is, from {@link ApiSpec#material()}.
     *
     * @return the CycloneDX material type, e.g. {@code initialization-vector}, or empty
     */
    public Optional<String> material() {
        return Optional.ofNullable(spec.material());
    }

    /**
     * Adds a call.
     *
     * @param event the call, of the node's API
     */
    void add(CryptoEvent event) {
        events.add(event);
    }

    /**
     * The calls, each an event of its own.
     *
     * @return the events in the order they were processed; unmodifiable
     */
    public List<CryptoEvent> events() {
        return Collections.unmodifiableList(events);
    }

    /**
     * Where the calls are, also those stating nothing, e.g. an IV's constructor given bytes of
     * unknown length.
     *
     * @return the calls' locations, in the order they were processed
     */
    public List<DetectionSite> locations() {
        return events.stream().map(CryptoEvent::at).toList();
    }

    /**
     * Adds a node this one leads to.
     *
     * @param index the linking argument's position, or {@code -1} for a further event on the
     *        same object
     * @param child the node
     */
    void attach(int index, Detection child) {
        children.computeIfAbsent(index, k -> new ArrayList<>()).add(child);
    }

    /**
     * What the calls' arguments contribute, all calls' together, but for the arguments the spec
     * moves under another: those are children.
     *
     * @return values by argument index, ascending
     */
    public Map<Integer, List<Value>> values() {
        if (given != null) {
            return given;
        }
        final Map<Integer, List<Value>> values = new TreeMap<>();
        for (Arg arg : spec.args()) {
            if (arg.value() == null || arg.movedUnder() != null) {
                continue;
            }
            for (CryptoEvent e : events) {
                final List<Value> of = e.values().get(arg.index());
                if (of != null) {
                    values.computeIfAbsent(arg.index(), k -> new ArrayList<>(of.size())).addAll(of);
                }
            }
        }
        return values;
    }

    /**
     * The nodes this one leads to.
     *
     * @return children by argument index, ascending, {@code -1} for further events on the same
     *         object; unmodifiable
     */
    public Map<Integer, List<Detection>> children() {
        return Collections.unmodifiableMap(children);
    }
}
