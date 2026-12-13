package io.github.aloubyansky.cryptid.detection;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;

import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.ApiSpec;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.Context;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.Factory;

/**
 * An event on a crypto object, in the sense of CrySL's object and event model: the calls of one
 * specified API on an object, with what they contribute (an action, and values by argument
 * index), and the events they lead to: further events on the same object (children at {@code
 * -1}, e.g. {@code init} after {@code getInstance}) and events of the objects passed as arguments
 * (children at the argument's index, e.g. the creation of the key passed to {@code init}). A tree
 * of events rooted at an API that reports on its own is a finding. The input of model building
 * ({@code AssetAssembler}).
 *
 * <p>
 * Values and children are kept by ascending index, the order model building visits them in.
 * Mutable while {@link CryptoDetector} builds it.
 */
public final class Detection {

    /**
     * The name an algorithm value has where nothing is known about it but the API choosing it:
     * modeled as an {@code unknown} algorithm of the API's kind. Not a name code can give: it
     * holds a colon, which no algorithm name does.
     */
    public static final String UNKNOWN_ALGORITHM = "cryptid:unknown";

    /**
     * What an event's call states itself, e.g. the algorithm a constructor implements or the
     * operation mode of {@code init}.
     *
     * @param spec the action factory description from the API spec
     * @param location the call's location
     */
    public record Action(Factory spec, DetectionSite location) {
    }

    /**
     * What an argument contributes to an event.
     *
     * @param spec the value factory description from the API spec
     * @param constant the resolved constant or {@link #UNKNOWN_ALGORITHM}
     * @param location where the value was chosen
     */
    public record Value(Factory spec, Object constant, DetectionSite location) {
    }

    private final ApiSpec spec;
    private final Context context;
    private final String file;
    private Action action;
    private final Map<Integer, List<Value>> values = new TreeMap<>();
    private final Map<Integer, List<Detection>> children = new TreeMap<>();
    private final List<DetectionSite> locations = new ArrayList<>();

    private Detection(ApiSpec spec, Context context, String file) {
        this.spec = spec;
        this.context = context;
        this.file = file;
    }

    /**
     * Starts an event.
     *
     * @param spec the API's spec
     * @param context its context here: the spec's own or a role's
     * @param file the source file of the call, prefixed with the artifact path
     * @return the event
     */
    static Detection of(ApiSpec spec, Context context, String file) {
        return new Detection(spec, context, file);
    }

    /**
     * The spec of the API whose calls this event holds.
     *
     * @return the spec
     */
    ApiSpec spec() {
        return spec;
    }

    /**
     * The context, as in the specs.
     *
     * @return the event's role: its spec's context, or the role the parent gives it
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
     * What the event's calls state themselves, e.g. the algorithm a constructor implements or the
     * operation mode of {@code init}.
     *
     * @return the action of the last call stating one, or empty
     */
    public Optional<Action> action() {
        return Optional.ofNullable(action);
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
     * Records where one of the event's calls is.
     *
     * @param loc the call's location
     */
    void at(DetectionSite loc) {
        locations.add(loc);
    }

    /**
     * Where the event's calls are, also those stating nothing, e.g. an IV's constructor given bytes
     * of unknown length.
     *
     * @return the calls' locations, in the order they were processed; unmodifiable
     */
    public List<DetectionSite> locations() {
        return Collections.unmodifiableList(locations);
    }

    /**
     * Sets the action; a later call's action replaces an earlier one's.
     *
     * @param a the action
     */
    void action(Action a) {
        this.action = a;
    }

    /**
     * Adds what an argument contributes.
     *
     * @param index the argument's position, or the child position it is moved under
     * @param value the value
     */
    void addValue(int index, Value value) {
        values.computeIfAbsent(index, k -> new ArrayList<>()).add(value);
    }

    /**
     * Adds an event this one leads to.
     *
     * @param index the linking argument's position, or {@code -1} for a further event on the
     *        same object
     * @param child the event
     */
    void attach(int index, Detection child) {
        children.computeIfAbsent(index, k -> new ArrayList<>()).add(child);
    }

    /**
     * What the event's calls' arguments contribute.
     *
     * @return values by argument index, ascending; unmodifiable
     */
    public Map<Integer, List<Value>> values() {
        return Collections.unmodifiableMap(values);
    }

    /**
     * The events this one leads to.
     *
     * @return children by argument index, ascending, {@code -1} for further events on the same
     *         object; unmodifiable
     */
    public Map<Integer, List<Detection>> children() {
        return Collections.unmodifiableMap(children);
    }
}
