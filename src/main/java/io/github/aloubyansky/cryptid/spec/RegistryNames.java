package io.github.aloubyansky.cryptid.spec;

import java.util.List;
import java.util.Map;

/**
 * The names of the specs' registries ({@link CryptoApiSpecs.Registry}) as read from the analyzed
 * code, as one JAR sees the analyzed classes.
 */
@FunctionalInterface
public interface RegistryNames {

    /** No registry read: a registry's names translate nothing. */
    RegistryNames NONE = table -> Map.of();

    /**
     * A registry's names.
     *
     * @param table the registry's table name
     * @return its key -> translated name entries; empty if no analyzed artifact has the registry
     */
    Map<String, String> table(String table);

    /**
     * The other names of a JCA service registered under a name, by the providers of the analyzed
     * artifacts and the JDK, see {@link CryptoApiSpecs.Factory#registered()}.
     *
     * @param type the service type, e.g. {@code Signature}
     * @param name a name a provider registers, as a service or an alias
     * @return the service's own name, then its aliases; empty if no provider registers the name
     */
    default List<String> registered(String type, String name) {
        return List.of();
    }

    /**
     * Whether a JCA service rejects a name: providers register it, but only for services of other
     * types, e.g. {@code SHA-256} for a {@code Mac}. A name no provider registers isn't said to be
     * rejected: its provider may not be among those analyzed.
     *
     * @param type the service type, e.g. {@code Mac}
     * @param name the name, for a {@code Cipher} a transformation
     * @return {@code true} if it's a name of something else
     */
    default boolean rejects(String type, String name) {
        return false;
    }
}
