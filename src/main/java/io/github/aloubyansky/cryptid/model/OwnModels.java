package io.github.aloubyansky.cryptid.model;

import java.util.Optional;
import java.util.Set;

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.PasswordBasedKeyDerivationFunction;
import com.ibm.mapper.model.PseudorandomNumberGenerator;
import com.ibm.mapper.utils.DetectionLocation;

/**
 * Model nodes of cryptid's own, for algorithms sonar-cryptography's model has no class for and its
 * mappers would turn into a node of the wrong kind: each mapper's default builds an algorithm of
 * that mapper's kind under the raw name, e.g. {@code Argon2BytesGenerator} as a message digest.
 * A spec names the node with {@code model}, so it is chosen by the API called, not by a name.
 */
public final class OwnModels {

    private OwnModels() {
    }

    /**
     * The names specs can give as {@code model}.
     *
     * @return the names
     */
    public static Set<String> names() {
        return Set.of(Argon2.NAME, BCrypt.NAME, DefaultRandom.NAME);
    }

    /**
     * Creates a node.
     *
     * @param name the node's name in the specs
     * @param location where it is detected
     * @return the node, or empty for an unknown name
     */
    static Optional<INode> create(String name, DetectionLocation location) {
        if (Argon2.NAME.equals(name)) {
            return Optional.of(new Argon2(location));
        }
        if (DefaultRandom.NAME.equals(name)) {
            return Optional.of(new DefaultRandom(location));
        }
        return BCrypt.NAME.equals(name) ? Optional.of(new BCrypt(location)) : Optional.empty();
    }

    /**
     * Creates a node a value names, for a spec's model: a random generator under the name the code
     * gives it, e.g. {@code SHA1PRNG}, {@code NativePRNG}, {@code DRBG}, Bouncy Castle FIPS's {@code
     * DEFAULT}. CycloneDX's registry names NIST's DRBGs (Hash_DRBG, HMAC_DRBG, CTR_DRBG), which the
     * JCA's names don't say: the JDK's DRBG is one of them by its configuration.
     *
     * @param model the node's name in the specs
     * @param value the name the call gives
     * @param location where it is detected
     * @return the node, or empty for a model that takes no name
     */
    static Optional<INode> named(String model, String value, DetectionLocation location) {
        if (!DefaultRandom.NAME.equals(model)) {
            return Optional.empty();
        }
        return Optional.of(value == null || value.isBlank() ? new DefaultRandom(location) : new DefaultRandom(value, location));
    }

    /** Argon2, the password hashing function of RFC 9106. */
    static final class Argon2 extends Algorithm implements PasswordBasedKeyDerivationFunction {

        /** The node's name, in the specs and in the CBOM. */
        static final String NAME = "Argon2";

        /**
         * Creates the node.
         *
         * @param location where it is detected
         */
        Argon2(DetectionLocation location) {
            super(NAME, PasswordBasedKeyDerivationFunction.class, location);
        }
    }

    /** bcrypt, the Blowfish-based password hashing function of Provos and Mazières (USENIX 1999). */
    static final class BCrypt extends Algorithm implements PasswordBasedKeyDerivationFunction {

        /** The node's name, in the specs and in the CBOM. */
        static final String NAME = "bcrypt";

        /**
         * Creates the node.
         *
         * @param location where it is detected
         */
        BCrypt(DetectionLocation location) {
            super(NAME, PasswordBasedKeyDerivationFunction.class, location);
        }
    }

    /**
     * A random bit generator: under the name the code gives it, or {@code DRBG} where it gives none,
     * e.g. {@code new SecureRandom()}, whose generator the platform chooses, from the JDK's {@code
     * securerandom.source} and its providers' order.
     */
    static final class DefaultRandom extends Algorithm implements PseudorandomNumberGenerator {

        /** The node's name, in the specs and in the CBOM. */
        static final String NAME = "DRBG";

        /**
         * Creates the node.
         *
         * @param location where it is detected
         */
        DefaultRandom(DetectionLocation location) {
            this(NAME, location);
        }

        /**
         * Creates the node of a generator the code names.
         *
         * @param name the name
         * @param location where it is detected
         */
        DefaultRandom(String name, DetectionLocation location) {
            super(name, PseudorandomNumberGenerator.class, location);
        }
    }

}
