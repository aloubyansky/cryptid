package io.github.aloubyansky.cryptid.spec;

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
}
