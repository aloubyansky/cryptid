package io.github.aloubyansky.cryptid.spec;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Pattern;

import org.cyclonedx.Version;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * CycloneDX's registry of cryptography definitions: the identifiers an {@code ellipticCurve} and
 * an {@code algorithmFamily} must be one of, as the CycloneDX library ships them with the 1.7
 * schema ({@code cryptography-defs.schema.json}), and the families' variants' naming patterns,
 * from the registry itself ({@code cryptography-defs.json}, a resource of ours, see its README).
 * The registry is CycloneDX's vocabulary, not a table of ours; only what the schema validates
 * against is written.
 */
public final class CryptographyDefs {

    /** The schema in the CycloneDX library: the valid identifiers. */
    static final String SCHEMA = "/cryptography-defs.schema.json";

    /** The registry, with the variants' naming patterns. */
    static final String REGISTRY = "/cyclonedx/cryptography-defs.json";

    private static final CryptographyDefs INSTANCE = load();

    /**
     * A family's variant: its name pattern, as a regular expression, the literal its names start
     * with, which is checked before a {@code Matcher} is made, and its primitive, if any.
     */
    private record Variant(String family, Pattern pattern, String prefix, String primitive) {
    }

    /** Marks a curve name in several groups of the registry. */
    private static final String AMBIGUOUS = "";

    /** Registry identifiers of elliptic curves, e.g. {@code secg/secp256r1}, by curve name, ignoring case. */
    private final Map<String, String> curves;
    /** The families the schema accepts, by name, ignoring case. */
    private final Map<String, String> families;
    /** The variants of the families the schema accepts. */
    private final List<Variant> variants;

    private CryptographyDefs(Map<String, String> curves, Map<String, String> families, List<Variant> variants) {
        this.curves = curves;
        this.families = families;
        this.variants = variants;
    }

    /**
     * The registry: the CycloneDX library's identifiers, with our copy's patterns.
     *
     * @return the registry
     */
    public static CryptographyDefs get() {
        return INSTANCE;
    }

    /**
     * The registry identifier of an elliptic curve by its name, e.g. {@code secg/secp256r1} for
     * {@code secp256r1}: the identifier whose name, after the group, is the name, ignoring case.
     *
     * @param name the curve's name
     * @return the identifier; empty if the registry has none of that name, or several, in
     *         different groups
     */
    public Optional<String> ellipticCurve(String name) {
        final String id = name == null ? null : curves.get(name);
        return id == null || id == AMBIGUOUS ? Optional.empty() : Optional.of(id);
    }

    /**
     * The family of an algorithm by its name: the family of that name, ignoring case, else the one
     * whose variants' patterns match it, e.g. {@code AES} for {@code AES-128-CBC-PKCS5}. Where the
     * patterns of several families match, as {@code RSA-PKCS1-1.5-SHA-256} matches RSASSA-PKCS1's
     * and RSAES-PKCS1's, the variants of the algorithm's primitive decide.
     *
     * @param name the algorithm's name
     * @param primitive its primitive as CycloneDX writes it, e.g. {@code signature}, or {@code null}
     * @return the family; empty if none matches, or several remain, or the schema doesn't accept it
     */
    public Optional<String> algorithmFamily(String name, String primitive) {
        if (name == null) {
            return Optional.empty();
        }
        final String named = families.get(name);
        if (named != null) {
            return Optional.of(named);
        }
        // the one family matched, and the one of the primitive; null if none, AMBIGUOUS if several
        String matched = null;
        String ofPrimitive = null;
        for (Variant v : variants) {
            if (!name.startsWith(v.prefix()) || !v.pattern().matcher(name).matches()) {
                continue;
            }
            matched = merge(matched, v.family());
            if (primitive != null && primitive.equals(v.primitive())) {
                ofPrimitive = merge(ofPrimitive, v.family());
            }
        }
        final String result = matched == AMBIGUOUS && ofPrimitive != null ? ofPrimitive : matched;
        return result == null || result == AMBIGUOUS ? Optional.empty() : Optional.of(result);
    }

    /** One family so far and another matched: the family if they're the same, else {@link #AMBIGUOUS}. */
    private static String merge(String sofar, String family) {
        return sofar == null || sofar.equals(family) ? family : AMBIGUOUS;
    }

    /**
     * The literal a variant's names start with: the pattern up to its first optional, group or
     * placeholder; none if alternatives aren't in a group, as in {@code x25519|x448}.
     */
    static String prefix(String variant) {
        int end = -1;
        int depth = 0;
        for (int i = 0; i < variant.length(); i++) {
            final char c = variant.charAt(i);
            if (c == '|' && depth == 0) {
                return "";
            } else if (c == '[' || c == '(' || c == '{') {
                depth++;
                end = end < 0 ? i : end;
            } else if (c == ']' || c == ')' || c == '}') {
                depth--;
            }
        }
        return end < 0 ? variant : variant.substring(0, end);
    }

    /**
     * The primitive of an algorithm by its name, as the registry's variants have it: the one all
     * the variants whose patterns match the name agree on, or, for a name that is only a family's,
     * e.g. {@code ARIA} without a key size, all that family's variants.
     *
     * @param name the algorithm's name
     * @return the primitive as CycloneDX writes it, e.g. {@code kdf}; empty if no variant matches,
     *         or they don't agree, or none has a primitive
     */
    public Optional<String> primitive(String name) {
        if (name == null) {
            return Optional.empty();
        }
        String agreed = null;
        boolean matched = false;
        for (Variant v : variants) {
            if (name.startsWith(v.prefix()) && v.pattern().matcher(name).matches()) {
                matched = true;
                agreed = mergePrimitive(agreed, v.primitive());
            }
        }
        final String family = matched ? null : families.get(name);
        if (family != null) {
            for (Variant v : variants) {
                if (v.family().equals(family)) {
                    agreed = mergePrimitive(agreed, v.primitive());
                }
            }
        }
        return agreed == null || agreed == AMBIGUOUS ? Optional.empty() : Optional.of(agreed);
    }

    /**
     * One primitive so far and another variant's: the primitive if they agree, else {@link
     * #AMBIGUOUS}; a variant without a primitive says nothing.
     */
    private static String mergePrimitive(String sofar, String primitive) {
        if (primitive == null || sofar == AMBIGUOUS) {
            return sofar;
        }
        return sofar == null || sofar.equals(primitive) ? primitive : AMBIGUOUS;
    }

    /**
     * A variant's naming pattern as a regular expression: {@code [x]} is optional, {@code (a|b)}
     * one of the alternatives, {@code {name}} any value, e.g. a hash algorithm's name, and the
     * rest literal.
     */
    static Pattern pattern(String variant) {
        final StringBuilder regex = new StringBuilder();
        for (int i = 0; i < variant.length(); i++) {
            final char c = variant.charAt(i);
            switch (c) {
                case '[' -> regex.append("(?:");
                case ']' -> regex.append(")?");
                case '(' -> regex.append("(?:");
                case ')' -> regex.append(')');
                case '|' -> regex.append('|');
                case '{' -> {
                    final int end = variant.indexOf('}', i);
                    if (end < 0) {
                        throw new IllegalArgumentException("Unclosed { in " + variant);
                    }
                    regex.append(".+?");
                    i = end;
                }
                default -> {
                    if ("\\.^$*+?{}[]()|".indexOf(c) >= 0) {
                        regex.append('\\');
                    }
                    regex.append(c);
                }
            }
        }
        return Pattern.compile(regex.toString());
    }

    private static CryptographyDefs load() {
        final JsonNode schema = read(Version.class, SCHEMA).path("definitions");
        final Map<String, String> curves = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        for (JsonNode id : schema.path("ellipticCurvesEnum").path("enum")) {
            final String s = id.asText();
            curves.merge(s.substring(s.indexOf('/') + 1), s, (a, b) -> AMBIGUOUS);
        }
        final Set<String> accepted = new HashSet<>();
        schema.path("algorithmFamiliesEnum").path("enum").forEach(f -> accepted.add(f.asText()));
        if (curves.isEmpty() || accepted.isEmpty()) {
            throw new IllegalStateException(SCHEMA + " lists no elliptic curves or algorithm families");
        }
        final Map<String, String> families = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        final List<Variant> variants = new ArrayList<>();
        for (JsonNode a : read(CryptographyDefs.class, REGISTRY).path("algorithms")) {
            final String family = a.path("family").asText();
            if (!accepted.contains(family)) {
                continue;
            }
            families.put(family, family);
            for (JsonNode v : a.path("variant")) {
                final String variant = v.path("pattern").asText();
                variants.add(new Variant(family, pattern(variant), prefix(variant),
                        v.hasNonNull("primitive") ? v.path("primitive").asText() : null));
            }
        }
        if (variants.isEmpty()) {
            throw new IllegalStateException(REGISTRY + " has no variants of the families " + SCHEMA + " accepts");
        }
        return new CryptographyDefs(curves, families, variants);
    }

    private static JsonNode read(Class<?> loader, String resource) {
        try (InputStream in = loader.getResourceAsStream(resource)) {
            if (in == null) {
                throw new IllegalStateException("Missing resource " + resource);
            }
            return new ObjectMapper().readTree(in);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
