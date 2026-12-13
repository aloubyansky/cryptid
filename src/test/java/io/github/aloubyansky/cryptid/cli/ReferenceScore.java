package io.github.aloubyansky.cryptid.cli;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLMapper;

/**
 * Scores a CBOM against a reference CBOM (docs/reference-cbom.md): for each reviewed entry, which
 * of the assets a correct CBOM reports at its site the CBOM reports, and what else it reports there.
 *
 * <p>
 * An expected algorithm is <em>found</em> when the CBOM has an algorithm at the site with the
 * same primitive and the same family, the name's first part, e.g. {@code AES} for {@code AES-KW};
 * <em>exact</em> when the name is the same too. Key material is found by its material type and the
 * algorithm it's for, a protocol by its name. The digests an expected asset {@code uses}, and the
 * algorithm key material is {@code for}, are counted as part of it, not as extras. An entry's site is
 * its component, class, method and line; a {@code chosen-at} caller's, its component, class and line.
 * A {@code copy-of} entry is the other's, at its own component, with the other's callers in the
 * same component.
 */
final class ReferenceScore {

    /** An asset of the CBOM at a site. */
    record Actual(String name, String kind, String primitive, String materialType) {
    }

    /** An expected asset's outcome: its site, a description, and whether found and exact. */
    record Outcome(String component, String site, String asset, boolean found, boolean exact) {

        /** The outcome's key in the baseline. */
        String key() {
            return site + "\t" + asset;
        }
    }

    /**
     * The outcomes, the assets the CBOM reports at reviewed sites that no entry expects, and,
     * counted on their own, its {@code unknown} ones there: an algorithm chosen at runtime, or not
     * followed, of the API's kind, and material for one.
     */
    record Result(List<Outcome> outcomes, Map<String, List<String>> extras, Map<String, List<String>> unknowns) {

        /**
         * A summary: totals, and per component.
         *
         * @return lines of text
         */
        List<String> report() {
            final Map<String, int[]> byComponent = new TreeMap<>();
            for (Outcome o : outcomes) {
                final int[] n = byComponent.computeIfAbsent(o.component(), k -> new int[4]);
                n[0]++;
                n[1] += o.found() ? 1 : 0;
                n[2] += o.exact() ? 1 : 0;
            }
            extras.forEach((site, names) -> byComponent.computeIfAbsent(artifact(site.substring(0, site.indexOf('|'))),
                    k -> new int[4])[3] += names.size());
            final List<String> lines = new ArrayList<>();
            int expected = 0;
            int found = 0;
            int exact = 0;
            int extra = 0;
            lines.add(String.format("%-40s %8s %6s %6s %6s", "component", "expected", "found", "exact", "extra"));
            for (Map.Entry<String, int[]> e : byComponent.entrySet()) {
                final int[] n = e.getValue();
                lines.add(String.format("%-40s %8d %6d %6d %6d", e.getKey(), n[0], n[1], n[2], n[3]));
                expected += n[0];
                found += n[1];
                exact += n[2];
                extra += n[3];
            }
            lines.add(String.format("%-40s %8d %6d %6d %6d", "total", expected, found, exact, extra));
            lines.add(String.format("recall %.1f%%, exact identity %.1f%% of found, precision %.1f%%",
                    100.0 * found / Math.max(1, expected),
                    100.0 * exact / Math.max(1, found), 100.0 * found / Math.max(1, found + extra)));
            lines.add(String.format("unknown at reviewed sites: %d, at %d sites",
                    unknowns.values().stream().mapToInt(List::size).sum(), unknowns.size()));
            return lines;
        }
    }

    private ReferenceScore() {
    }

    /**
     * Scores a CBOM.
     *
     * @param cbom the CBOM, CycloneDX JSON
     * @param reference the reference, YAML
     * @return the outcome of every expected asset, and the extras
     * @throws IOException if either can't be read
     */
    static Result score(Path cbom, Path reference) throws IOException {
        final Map<String, List<Actual>> bySite = new HashMap<>();
        final Map<String, List<Actual>> byLine = new HashMap<>();
        index(new ObjectMapper().readTree(cbom.toFile()), bySite, byLine);
        final JsonNode entries = new YAMLMapper().readTree(reference.toFile()).path("entries");
        final Map<String, JsonNode> byKey = new HashMap<>();
        for (JsonNode e : entries) {
            byKey.put(e.path("at").path("component").asText() + "|" + e.path("at").path("class").asText() + "|"
                    + e.path("at").path("line").asInt(), e);
        }
        final List<Outcome> outcomes = new ArrayList<>();
        final Map<String, List<String>> extras = new TreeMap<>();
        final Map<String, List<String>> unknowns = new TreeMap<>();
        for (JsonNode e : entries) {
            if (!"reviewed".equals(e.path("status").asText())) {
                continue;
            }
            final JsonNode at = e.path("at");
            final String purl = at.path("component").asText();
            final String gav = gav(purl);
            JsonNode source = e;
            boolean copy = false;
            if (e.hasNonNull("copy-of")) {
                source = byKey
                        .get(e.path("copy-of").asText() + "|" + at.path("class").asText() + "|" + at.path("line").asInt());
                copy = true;
                if (source == null) {
                    throw new IllegalStateException("copy-of without its entry: " + e);
                }
            }
            final String site = gav + "|" + at.path("class").asText() + "|" + at.path("method").asText() + "|"
                    + at.path("line").asInt();
            score(gav, site, source.path("assets"), bySite.getOrDefault(site, List.of()), outcomes, extras, unknowns);
            for (JsonNode c : source.path("chosen-at")) {
                if (!c.has("assets")) {
                    continue;
                }
                final JsonNode cat = c.path("at");
                if (copy && cat.has("component")) {
                    // a caller in another component isn't the bundled copy's
                    continue;
                }
                final String cgav = cat.has("component")
                        ? gav(purl.replaceFirst("/keycloak-[^@/]+@", "/" + cat.path("component").asText() + "@"))
                        : gav;
                final String line = cgav + "|" + cat.path("class").asText() + "|" + cat.path("line").asInt();
                score(cgav, line, c.path("assets"), byLine.getOrDefault(line, List.of()), outcomes, extras, unknowns);
            }
        }
        return new Result(outcomes, extras, unknowns);
    }

    /** Scores the expected assets at one site against the CBOM's there. */
    private static void score(String gav, String site, JsonNode expected, List<Actual> actual, List<Outcome> outcomes,
            Map<String, List<String>> extras, Map<String, List<String>> unknowns) {
        if (!expected.isArray() || expected.isEmpty()) {
            return;
        }
        final Set<Actual> used = new HashSet<>();
        final Set<String> parts = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
        for (JsonNode x : expected) {
            x.path("uses").forEach(u -> parts.add(u.asText()));
            forAlgorithms(x).forEach(parts::add);
            boolean found = false;
            boolean exact = false;
            if (isMaterial(x)) {
                // the key for its algorithm, else one generic for it, else any of its type
                Actual best = null;
                int rank = 0;
                for (Actual a : actual) {
                    if (matches(x, a)) {
                        final int r = forMatches(x, a, false) ? 3 : forMatches(x, a, true) ? 2 : 1;
                        if (r > rank) {
                            rank = r;
                            best = a;
                        }
                    }
                }
                if (best != null) {
                    found = true;
                    exact = rank == 3;
                    final Actual b = best;
                    final int r = rank;
                    // keys equally good stand for it too, e.g. the same key reported twice
                    actual.stream()
                            .filter(a -> matches(x, a) && (forMatches(x, a, false) ? 3 : forMatches(x, a, true) ? 2 : 1) == r)
                            .forEach(used::add);
                    used.add(b);
                }
            } else {
                for (Actual a : actual) {
                    if (matches(x, a)) {
                        found = true;
                        used.add(a);
                        exact |= a.name().equalsIgnoreCase(x.path("name").asText());
                    }
                }
            }
            outcomes.add(new Outcome(artifact(gav), site, describe(x), found, exact));
        }
        for (Actual a : actual) {
            if (used.contains(a) || "algorithm".equals(a.kind()) && covers(parts, a.name())) {
                continue;
            }
            if (a.name().equals("unknown") || a.name().endsWith("@unknown")) {
                unknowns.computeIfAbsent(site, k -> new ArrayList<>()).add(a.name());
            } else {
                extras.computeIfAbsent(site, k -> new ArrayList<>()).add(a.name());
            }
        }
    }

    /**
     * Whether an algorithm's name is one an expected asset uses or is for, or inside one of those,
     * e.g. HMAC-SHA-256's SHA-256, or PBKDF2-HMAC-SHA-1's SHA-1.
     */
    private static boolean covers(Set<String> parts, String name) {
        final String n = name.toUpperCase(Locale.ROOT);
        for (String p : parts) {
            final String u = p.toUpperCase(Locale.ROOT);
            if (u.equals(n) || u.contains(n) || family(p).equalsIgnoreCase(family(name))
                    || u.replace("-", "").equals(n.replace("-", ""))
                    || GENERIC.getOrDefault(family(p), "").equalsIgnoreCase(family(name))) {
                return true;
            }
        }
        return false;
    }

    /** Whether an asset of the CBOM is an expected one. */
    private static boolean matches(JsonNode x, Actual a) {
        if (isMaterial(x)) {
            // found by its type; exact also when for the expected algorithm
            return "related-crypto-material".equals(a.kind()) && x.path("material-type").asText().equals(a.materialType());
        }
        if ("protocol".equals(x.path("type").asText())) {
            return "protocol".equals(a.kind()) && a.name().equalsIgnoreCase(x.path("name").asText());
        }
        // key generation's primitive is the key's use, which the generator doesn't say
        final boolean keygen = x.path("functions").toString().contains("keygen");
        if (!"algorithm".equals(a.kind()) || !keygen && !x.path("primitive").asText().equals(a.primitive())) {
            return false;
        }
        final String name = x.path("name").asText();
        return "unknown".equals(name) || a.name().equalsIgnoreCase(name)
                || family(alias(name)).equalsIgnoreCase(family(a.name()));
    }

    /**
     * Whether key material of the CBOM is for an expected one's algorithm: of its family, or, unless
     * strict, of a family generic for it, e.g. EdDSA for Ed25519.
     */
    private static boolean forMatches(JsonNode x, Actual a, boolean generic) {
        final List<String> fors = forAlgorithms(x);
        if (fors.isEmpty()) {
            return true;
        }
        final String actualFor = a.name().contains("@") ? a.name().substring(a.name().indexOf('@') + 1) : "";
        return fors.stream().anyMatch(f -> family(f).equalsIgnoreCase(family(actualFor))
                || generic && GENERIC.getOrDefault(family(f), "").equalsIgnoreCase(family(actualFor)));
    }

    /** Families a CBOM may name instead of a specific one. */
    private static final Map<String, String> GENERIC = Map.of("Ed25519", "EdDSA", "Ed448", "EdDSA");

    private static boolean isMaterial(JsonNode x) {
        return "related-crypto-material".equals(x.path("type").asText());
    }

    /** The algorithms key material is for: one, a list, or a set of possibilities. */
    private static List<String> forAlgorithms(JsonNode x) {
        final JsonNode f = x.path("for");
        final List<String> result = new ArrayList<>();
        if (f.isTextual()) {
            result.add(f.asText());
        } else if (f.isArray()) {
            f.forEach(n -> result.add(n.asText()));
        } else if (f.isObject()) {
            f.path("possibilities").forEach(n -> result.add(n.asText()));
        }
        return result;
    }

    /** The family of an algorithm's name, its first part, e.g. AES of AES-256-GCM. */
    private static String family(String name) {
        final int dash = name.indexOf('-');
        return dash < 0 ? name : name.substring(0, dash);
    }

    /** Names of ours whose family the CBOM spells otherwise. */
    private static String alias(String name) {
        return switch (name) {
            case "ConcatKDF" -> "ConcatenationKDF";
            default -> name;
        };
    }

    private static String describe(JsonNode x) {
        final StringBuilder sb = new StringBuilder(x.path("name").asText());
        if (isMaterial(x)) {
            sb.append(" (").append(x.path("material-type").asText()).append(" for ").append(String.join("|", forAlgorithms(x)))
                    .append(')');
        }
        if (x.has("uses")) {
            final List<String> uses = new ArrayList<>();
            x.path("uses").forEach(u -> uses.add(u.asText()));
            sb.append(" uses ").append(String.join("+", uses));
        }
        return sb.toString();
    }

    /** The CBOM's assets by site: component, class, method and line; and by component, class and line. */
    private static void index(JsonNode bom, Map<String, List<Actual>> bySite, Map<String, List<Actual>> byLine) {
        for (JsonNode c : bom.path("components")) {
            final JsonNode cp = c.path("cryptoProperties");
            if (cp.isMissingNode()) {
                continue;
            }
            final Actual a = new Actual(c.path("name").asText(), cp.path("assetType").asText(),
                    cp.path("algorithmProperties").path("primitive").asText(null),
                    cp.path("relatedCryptoMaterialProperties").path("type").asText(null));
            for (JsonNode o : c.path("evidence").path("occurrences")) {
                final String[] location = o.path("location").asText().split("/", 4);
                final String symbol = o.path("symbol").asText();
                final int hash = symbol.indexOf('#');
                if (location.length < 4 || hash < 0 || !o.has("line")) {
                    continue;
                }
                final String gav = location[0] + ":" + location[1] + ":" + location[2];
                final String cls = symbol.substring(0, hash);
                bySite.computeIfAbsent(gav + "|" + cls + "|" + symbol.substring(hash + 1) + "|" + o.path("line").asInt(),
                        k -> new ArrayList<>()).add(a);
                byLine.computeIfAbsent(gav + "|" + cls + "|" + o.path("line").asInt(), k -> new ArrayList<>()).add(a);
            }
        }
    }

    /** group:artifact:version of a Maven purl. */
    private static String gav(String purl) {
        final String core = purl.substring("pkg:maven/".length()).replaceFirst("\\?.*", "");
        final String[] ga = core.substring(0, core.indexOf('@')).split("/");
        return ga[0] + ":" + ga[1] + ":" + core.substring(core.indexOf('@') + 1);
    }

    private static String artifact(String gav) {
        return gav.split(":")[1];
    }

    /**
     * Compares a result with a baseline: expected assets found in the baseline and not now.
     *
     * @param result the result
     * @param baseline the baseline file: per expected asset, its key and found or missed
     * @return the regressions, and the improvements, by key
     * @throws IOException if the baseline can't be read
     */
    static Map<String, List<String>> compare(Result result, Path baseline) throws IOException {
        final Map<String, String> before = new HashMap<>();
        if (Files.exists(baseline)) {
            for (String line : Files.readAllLines(baseline)) {
                final int tab = line.lastIndexOf('\t');
                if (tab > 0 && !line.startsWith("#")) {
                    before.put(line.substring(0, tab), line.substring(tab + 1));
                }
            }
        }
        final Map<String, List<String>> diff = new LinkedHashMap<>();
        diff.put("regressions", new ArrayList<>());
        diff.put("improvements", new ArrayList<>());
        for (Outcome o : result.outcomes()) {
            final String was = before.get(o.key());
            if ("found".equals(was) && !o.found()) {
                diff.get("regressions").add(o.key());
            } else if ("missed".equals(was) && o.found()) {
                diff.get("improvements").add(o.key());
            }
        }
        return diff;
    }

    /**
     * Writes a result as a baseline.
     *
     * @param result the result
     * @param baseline the file to write
     * @throws IOException if it can't be written
     */
    static void write(Result result, Path baseline) throws IOException {
        final Set<String> lines = new TreeSet<>();
        for (Outcome o : result.outcomes()) {
            lines.add(o.key() + "\t" + (o.found() ? "found" : "missed"));
        }
        final List<String> out = new ArrayList<>();
        out.add("# Outcomes of the reference CBOM's expected assets in cryptid's CBOM: site, asset, found or missed.");
        out.add("# Written by KeycloakEndToEndIT with -Dreference.updateBaseline=true; see docs/reference-cbom.md.");
        out.addAll(lines);
        Files.write(baseline, out);
    }
}
