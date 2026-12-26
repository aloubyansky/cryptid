package io.github.aloubyansky.cryptid.spec;

import java.io.IOException;
import java.util.Set;

/**
 * The specs an analysis works from, loaded once and shared by analyses.
 *
 * <p>
 * Immutable and thread-safe.
 *
 * @param cryptoApis the crypto API specs, indexed for matching calls
 * @param implementationTypes binary names of the types crypto is implemented through: occurrences
 *        in their subtypes are provisions
 * @param entryPoints what makes a method an entry point, and a class instantiated
 */
public record Specs(CryptoApiMatcher cryptoApis, Set<String> implementationTypes, EntryPointSpecs entryPoints) {

    /** Copies the types. */
    public Specs {
        implementationTypes = Set.copyOf(implementationTypes);
    }

    /**
     * Loads the specs that ship.
     *
     * @return the specs
     * @throws IllegalStateException if they can't be loaded
     */
    public static Specs load() {
        try {
            return new Specs(new CryptoApiMatcher(CryptoApiSpecs.load()),
                    Set.copyOf(CryptoImplementationSpecs.load().implementationTypes()), EntryPointSpecs.load());
        } catch (IOException e) {
            throw new IllegalStateException("Failed to load the specs", e);
        }
    }
}
