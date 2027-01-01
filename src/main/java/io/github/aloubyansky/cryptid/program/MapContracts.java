package io.github.aloubyansky.cryptid.program;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.List;
import java.util.Set;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.dataformat.yaml.YAMLMapper;

/**
 * The contracts of the JDK's maps, from {@code map-contracts.yaml}: which calls store a value under
 * a key, and which return what was stored under one.
 *
 * @param specVersion the format version, {@value #VERSION}
 * @param owners the types declaring the methods, binary names
 * @param methods the methods
 * @param empties what gives an empty map nothing can be put into: static methods, {@code
 *        owner.name+descriptor}, and static fields, {@code owner.name}, of internal owners
 * @param constants static fields holding a map with entries nothing can be put into, named as {@code
 *        empties} are
 */
public record MapContracts(int specVersion, List<String> owners, List<Method> methods,
        Set<String> empties, Set<String> constants) {

    /** The format version this code reads. */
    static final int VERSION = 1;

    private static final String RESOURCE = "/map-contracts.yaml";

    /** What a call does to a map. */
    public enum Kind {
        /** Stores its value argument under its key argument. */
        put,
        /** Returns what was stored under its key argument. */
        get
    }

    /**
     * A map method.
     *
     * @param name the method name
     * @param descriptor the method descriptor
     * @param kind what it does
     * @param key the index of its key argument
     * @param value the index of its value argument, for a put
     */
    public record Method(String name, String descriptor, Kind kind, int key, Integer value) {
    }

    /** Normalizes missing lists to empty ones, and owners to internal names. */
    public MapContracts {
        owners = owners == null ? List.of() : owners.stream().map(o -> o.replace('.', '/')).toList();
        methods = methods == null ? List.of() : List.copyOf(methods);
        empties = empties == null ? Set.of() : Set.copyOf(empties);
        constants = constants == null ? Set.of() : Set.copyOf(constants);
    }

    /**
     * Whether nothing can be put into the map a field holds, whatever the methods reading it put into.
     *
     * @param field the field, {@code owner.name}
     * @return {@code true} if the map is immutable
     */
    boolean isImmutable(String field) {
        return empties.contains(field) || constants.contains(field);
    }

    /**
     * The contract of a call.
     *
     * @param owner the owner the call references, internal name
     * @param name the method name
     * @param descriptor the method descriptor
     * @return the method, or {@code null} if the call isn't one
     */
    public Method match(String owner, String name, String descriptor) {
        if (!owners.contains(owner)) {
            return null;
        }
        for (Method m : methods) {
            if (m.name().equals(name) && m.descriptor().equals(descriptor)) {
                return m;
            }
        }
        return null;
    }

    /**
     * Reads the contracts that ship.
     *
     * @return the contracts
     */
    static MapContracts load() {
        try (InputStream in = MapContracts.class.getResourceAsStream(RESOURCE)) {
            if (in == null) {
                throw new IOException("Missing resource " + RESOURCE);
            }
            final MapContracts c = new YAMLMapper()
                    .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, true)
                    .readValue(in, MapContracts.class);
            if (c.specVersion() != VERSION) {
                throw new IOException(RESOURCE + " has format version " + c.specVersion() + ", expected " + VERSION);
            }
            return c;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
