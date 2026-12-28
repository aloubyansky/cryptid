package io.github.aloubyansky.cryptid.detection;

import java.util.List;
import java.util.Map;

import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.ApiSpec;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.Factory;

/**
 * An event on a crypto object, in the sense of CrySL's object and event model: one call of a
 * specified API on the object, or creating it, with what the call's arguments say.
 *
 * @param spec the API's spec
 * @param at where the call is
 * @param values what the arguments may be, by the argument's position in the call, ascending; no
 *        entry for an argument nothing is known of or that says nothing by itself, e.g. a key
 * @param again whether another call of the API on the object runs before or after this one, not
 *        instead of it, e.g. a generator initialized twice: what the object made is of one of them
 */
public record CryptoEvent(ApiSpec spec, DetectionSite at, Map<Integer, List<Value>> values, boolean again) {

    /**
     * The name an algorithm value has where nothing is known about it but the API choosing it:
     * modeled as an {@code unknown} algorithm of the API's kind. Not a name code can give: it
     * holds a colon, which no algorithm name does.
     */
    public static final String UNKNOWN_ALGORITHM = "cryptid:unknown";

    /**
     * What an argument contributes to an event.
     *
     * @param spec the value factory description from the API spec
     * @param constant the resolved constant or {@link #UNKNOWN_ALGORITHM}
     * @param location where the value was chosen
     * @param servedClass for a value a callback only the JDK calls reads, the class a registration
     *        has to name for the value to count, see {@code Callers.Hit}; {@code null} otherwise
     */
    public record Value(Factory spec, Object constant, DetectionSite location, String servedClass) {

        /**
         * A value that counts whatever is registered.
         *
         * @param spec the value factory description from the API spec
         * @param constant the resolved constant or {@link #UNKNOWN_ALGORITHM}
         * @param location where the value was chosen
         */
        public Value(Factory spec, Object constant, DetectionSite location) {
            this(spec, constant, location, null);
        }
    }
}
