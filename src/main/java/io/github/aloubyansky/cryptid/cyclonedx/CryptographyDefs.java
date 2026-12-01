package io.github.aloubyansky.cryptid.cyclonedx;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import org.cyclonedx.Version;

/**
 * CycloneDX's registry of cryptography definitions, as the CycloneDX library ships it with the
 * 1.7 schema ({@code cryptography-defs.schema.json}): the identifiers an {@code ellipticCurve}
 * must be one of. The registry is CycloneDX's vocabulary, not a table of ours; the one the schema
 * validates against is the one used.
 */
final class CryptographyDefs {

    /** The resource in the CycloneDX library. */
    static final String RESOURCE = "/cryptography-defs.schema.json";

    private static final CryptographyDefs INSTANCE = load();

    /** Registry identifiers of elliptic curves, e.g. {@code secg/secp256r1}, by lower-case curve name. */
    private final Map<String, List<String>> curves;

    private CryptographyDefs(Map<String, List<String>> curves) {
        this.curves = curves;
    }

    /**
     * The registry the CycloneDX library ships.
     *
     * @return the registry
     */
    static CryptographyDefs get() {
        return INSTANCE;
    }

    /**
     * The registry identifier of an elliptic curve by its name, e.g. {@code secg/secp256r1} for
     * {@code secp256r1}: the identifier whose name, after the group, is the name, ignoring case.
     *
     * @param name the curve's name
     * @return the identifier; empty if the registry has none of that name, or several, in
     *     different groups
     */
    Optional<String> ellipticCurve(String name) {
        final List<String> ids = name == null ? List.of() : curves.getOrDefault(name.toLowerCase(Locale.ROOT), List.of());
        return ids.size() == 1 ? Optional.of(ids.get(0)) : Optional.empty();
    }

    private static CryptographyDefs load() {
        try (InputStream in = Version.class.getResourceAsStream(RESOURCE)) {
            if (in == null) {
                throw new IllegalStateException("The CycloneDX library has no " + RESOURCE);
            }
            final JsonNode definitions = new ObjectMapper().readTree(in).path("definitions");
            final Map<String, List<String>> curves = new HashMap<>();
            for (JsonNode id : definitions.path("ellipticCurvesEnum").path("enum")) {
                final String s = id.asText();
                curves.computeIfAbsent(s.substring(s.indexOf('/') + 1).toLowerCase(Locale.ROOT), k -> new ArrayList<>()).add(s);
            }
            if (curves.isEmpty()) {
                throw new IllegalStateException(RESOURCE + " lists no elliptic curves");
            }
            return new CryptographyDefs(curves);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
