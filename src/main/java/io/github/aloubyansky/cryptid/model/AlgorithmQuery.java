package io.github.aloubyansky.cryptid.model;

import java.util.List;
import java.util.Map;

import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.ApiSpec;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.Arg;

/**
 * What the code says of an algorithm.
 *
 * @param api the API the algorithm comes from: one name may mean different algorithms, e.g. {@code
 *        DH} from a {@code KeyAgreement} and from a {@code KeyPairGenerator}
 * @param name the name the code gives, or {@code null} where the API itself says which it is, e.g.
 *        {@code new AESEngine()}
 * @param keySize the size of its key in bits, or {@code null} if not known
 * @param parameters what else is known of it
 * @param parts the algorithms it's built from, e.g. a mode's engine
 */
public record AlgorithmQuery(ApiSpec api, String name, Integer keySize, Map<Parameter, Object> parameters,
        List<Part> parts) {

    /** What may be known of an algorithm besides its name and its key's size. */
    public enum Parameter {
        /** The block size in bits, an {@link Integer}. */
        BLOCK_SIZE,
        /** The digest size in bits, an {@link Integer}. */
        DIGEST_SIZE,
        /** The size of an authentication tag in bits, an {@link Integer}. */
        TAG_SIZE,
        /** An elliptic curve's name, a {@link String}. */
        CURVE,
        /** The name of a parameter set, a {@link String}. */
        PARAMETER_SET
    }

    /**
     * An algorithm given to another.
     *
     * @param argument the argument it's given as, which says its role, e.g. which of two digests is
     *        the mask generation function's
     * @param algorithm the algorithm
     */
    public record Part(Arg argument, AlgorithmQuery algorithm) {
    }

    /** Copies the collections. */
    public AlgorithmQuery {
        parameters = Map.copyOf(parameters);
        parts = List.copyOf(parts);
    }

    /**
     * An algorithm of which only the name is known.
     *
     * @param api the API
     * @param name the name the code gives, or {@code null}
     */
    public AlgorithmQuery(ApiSpec api, String name) {
        this(api, name, null, Map.of(), List.of());
    }

    /**
     * Whether an argument names an algorithm: by a name, or by a parameter set that says which it is,
     * e.g. {@code MLKEMParameters.ml_kem_768}.
     *
     * @param arg the argument's spec
     * @return {@code true} if its values can be a query's name
     */
    static boolean isName(Arg arg) {
        // a value moved under another argument's says more of that one, e.g. a mask generation function's digest
        return arg.value() != null && arg.movedUnder() == null && "AlgorithmFactory".equals(arg.value().factory())
                || isParameterSet(arg);
    }

    /** Whether an argument is a parameter set saying which algorithm it is, or whose key. */
    static boolean isParameterSet(Arg arg) {
        // the API's own, -1, as an engine's; not one moved under another argument
        return arg.value() != null && (arg.movedUnder() == null || arg.movedUnder() == -1)
                && "AlgorithmParameterFactory".equals(arg.value().factory())
                && "ANY".equals(arg.value().config().get("kind"));
    }
}
