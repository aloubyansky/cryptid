package io.github.aloubyansky.cryptid.cli;

import static org.junit.jupiter.api.Assertions.assertTrue;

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
import java.util.regex.Pattern;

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
 *
 * <p>
 * An entry or caller {@code reached: true}, e.g. as a recording of the application shows its line
 * running, is checked too: the CBOM should mark an asset it's found by reached there. So is a size
 * the code fixes, {@code size: 128}: the CBOM should state it, in the name or as the asset's size.
 */
final class ReferenceScore {

    /** An asset of the CBOM at a site. */
    record Actual(String name, String kind, String primitive, String materialType, String size, boolean reached) {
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
     * followed, of the API's kind, and material for one. {@code reached} has the sites known to be
     * reached where an expected asset is found, and whether the CBOM marks one of those reached;
     * {@code sizes} the found assets whose size the code fixes, and whether the CBOM states it;
     * {@code notRun} the sites judged never to run that the CBOM marks reached.
     */
    record Result(List<Outcome> outcomes, Map<String, List<String>> extras, Map<String, List<String>> unknowns,
            Map<String, Boolean> reached, Map<String, Boolean> sizes, Set<String> notRun) {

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
            lines.add(String.format("marked reached: %d of %d found sites known to be reached",
                    reached.values().stream().filter(m -> m).count(), reached.size()));
            reached.forEach((site, marked) -> {
                if (!marked) {
                    lines.add("  not marked reached: " + site);
                }
            });
            if (!notRun.isEmpty()) {
                lines.add("marked reached, though judged never to run: " + notRun.size());
                notRun.forEach(site -> lines.add("  never run: " + site));
            }
            lines.add(String.format("sizes: %d of %d the code fixes are stated",
                    sizes.values().stream().filter(s -> s).count(), sizes.size()));
            sizes.forEach((asset, stated) -> {
                if (!stated) {
                    lines.add("  size not stated: " + asset.replace('\t', ' '));
                }
            });
            return lines;
        }
    }

    private static final Path REFERENCES = Path.of("src/test/resources/reference");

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
        final Result result = new Result(new ArrayList<>(), new TreeMap<>(), new TreeMap<>(), new TreeMap<>(),
                new TreeMap<>(), new TreeSet<>());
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
            score(gav, site, source.path("assets"), bySite.getOrDefault(site, List.of()), copy ? null : reached(e), result);
            for (JsonNode c : source.path("chosen-at")) {
                if (!c.has("assets")) {
                    continue;
                }
                final JsonNode cat = c.path("at");
                if (copy && cat.has("component")) {
                    // a caller in another component isn't the bundled copy's
                    continue;
                }
                final String component = cat.path("component").asText(null);
                final String cgav = component == null ? gav
                        : gav(component.startsWith("pkg:") ? component
                                : purl.replaceFirst("/keycloak-[^@/]+@", "/" + component + "@"));
                final String line = cgav + "|" + cat.path("class").asText() + "|" + cat.path("line").asInt();
                // a copy's caller isn't the one seen running
                score(cgav, line, c.path("assets"), byLine.getOrDefault(line, List.of()),
                        copy ? null : reached(c), result);
            }
        }
        return result;
    }

    /** Whether an entry says that its site is reached, null if it doesn't know. */
    private static Boolean reached(JsonNode entry) {
        final JsonNode reached = entry.path("reached");
        return reached.isBoolean() ? reached.asBoolean() : null;
    }

    /** Scores the expected assets at one site against the CBOM's there. */
    private static void score(String gav, String site, JsonNode expected, List<Actual> actual, Boolean reached,
            Result result) {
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
            final String size = fixedSize(x);
            boolean stated = false;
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
                    stated = states(b, size);
                }
            } else {
                for (Actual a : actual) {
                    if (matches(x, a)) {
                        found = true;
                        used.add(a);
                        final String name = x.path("name").asText();
                        exact |= a.name().equalsIgnoreCase(name) || without(a.name(), size).equalsIgnoreCase(name)
                                || without(a.name(), x.path("parameters").path("curve").asText(null)).equalsIgnoreCase(name);
                        stated |= states(a, size);
                    }
                }
            }
            result.outcomes().add(new Outcome(artifact(gav), site, describe(x), found, exact));
            if (found && size != null) {
                result.sizes().put(site + "\t" + describe(x), stated);
            }
        }
        if (Boolean.FALSE.equals(reached) && used.stream().anyMatch(Actual::reached)) {
            result.notRun().add(site);
        }
        if (Boolean.TRUE.equals(reached) && !used.isEmpty()) {
            // one is enough: of several possibilities, a run shows the line, not which one it was
            result.reached().merge(site, used.stream().anyMatch(Actual::reached), Boolean::logicalOr);
        }
        for (Actual a : actual) {
            if (used.contains(a) || "algorithm".equals(a.kind()) && covers(parts, a.name())) {
                continue;
            }
            if (a.name().equals("unknown") || a.name().endsWith("@unknown")) {
                result.unknowns().computeIfAbsent(site, k -> new ArrayList<>()).add(a.name());
            } else {
                result.extras().computeIfAbsent(site, k -> new ArrayList<>()).add(a.name());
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

    /** The size in bits the code fixes for an expected asset, null if none or several are possible. */
    private static String fixedSize(JsonNode x) {
        final JsonNode size = x.path("parameters").path("size");
        final JsonNode value = size.has("value") ? size.path("value") : size;
        return value.isInt() ? value.asText() : null;
    }

    /** A name without a parameter the code fixes, which the reference has apart, e.g. EC-secp384r1's curve. */
    private static String without(String name, String parameter) {
        return parameter == null || parameter.isEmpty() ? name
                : name.replaceFirst("-" + Pattern.quote(parameter) + "(?=-|$)", "");
    }

    private static boolean states(Actual a, String size) {
        return size != null && size.equals(a.size());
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
        if ("unknown".equals(x.path("name").asText())) {
            // tells a site's unknown signature from its unknown digest
            sb.append(" (").append(x.path("primitive").asText()).append(')');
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
            // each value starts with the reached occurrence's bom-ref
            final Set<String> reached = new HashSet<>();
            for (JsonNode p : c.path("properties")) {
                if ("cryptid:reached".equals(p.path("name").asText())) {
                    reached.add(p.path("value").asText().split(" ", 2)[0]);
                }
            }
            for (JsonNode o : c.path("evidence").path("occurrences")) {
                final String[] location = o.path("location").asText().split("/", 4);
                final String symbol = o.path("symbol").asText();
                final int hash = symbol.indexOf('#');
                if (location.length < 4 || hash < 0 || !o.has("line")) {
                    continue;
                }
                final String gav = location[0] + ":" + location[1] + ":" + location[2];
                final String cls = symbol.substring(0, hash);
                final Actual a = new Actual(c.path("name").asText(), cp.path("assetType").asText(),
                        cp.path("algorithmProperties").path("primitive").asText(null),
                        cp.path("relatedCryptoMaterialProperties").path("type").asText(null),
                        cp.path("algorithmProperties").path("parameterSetIdentifier")
                                .asText(cp.path("relatedCryptoMaterialProperties").path("size").asText(null)),
                        reached.contains(o.path("bom-ref").asText()));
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
     * Scores a CBOM against a release's reference CBOM, prints the score and writes it to
     * {@code target}, and fails when what the baseline has as found isn't any more. With
     * {@code -Dreference.updateBaseline=true} the outcomes are recorded instead.
     *
     * @param cbom the CBOM
     * @param release the reference's name, e.g. {@code keycloak-26.8.2}
     * @throws IOException if a file can't be read or written
     */
    static void check(Path cbom, String release) throws IOException {
        final Path baseline = REFERENCES.resolve(release + ".baseline.tsv");
        final Result score = score(cbom, REFERENCES.resolve(release + ".yaml"));
        final List<String> report = new ArrayList<>(score.report());
        if (Boolean.getBoolean("reference.updateBaseline")) {
            write(score, baseline);
            report.add("Baseline written to " + baseline);
        } else {
            final Map<String, List<String>> diff = compare(score, baseline);
            if (!diff.get("improvements").isEmpty()) {
                report.add("Found since the baseline (rerun with -Dreference.updateBaseline=true to record them):");
                diff.get("improvements").forEach(k -> report.add("  " + k));
            }
            assertTrue(diff.get("regressions").isEmpty(), "Found in the baseline and not any more:\n  "
                    + String.join("\n  ", diff.get("regressions")));
        }
        Files.write(Files.createDirectories(Path.of("target")).resolve("reference-score-" + release + ".txt"), report);
        report.forEach(System.out::println);
    }

    /**
     * Compares a result with a baseline: expected assets found in the baseline and not now, and sites
     * marked reached and sizes stated in it and not now.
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
            compare(o.key(), o.found(), before, diff);
        }
        result.reached().forEach((site, marked) -> compare(reachedKey(site), marked, before, diff));
        result.sizes().forEach((asset, stated) -> compare(sizeKey(asset), stated, before, diff));
        return diff;
    }

    private static void compare(String key, boolean found, Map<String, String> before, Map<String, List<String>> diff) {
        final String was = before.get(key);
        if ("found".equals(was) && !found) {
            diff.get("regressions").add(key);
        } else if ("missed".equals(was) && found) {
            diff.get("improvements").add(key);
        }
    }

    /** The key in the baseline of whether a site known to be reached is marked so. */
    private static String reachedKey(String site) {
        return site + "\treached";
    }

    /** The key in the baseline of whether an asset's fixed size is stated. */
    private static String sizeKey(String asset) {
        return asset + "\tsize";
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
        result.reached().forEach((site, marked) -> lines.add(reachedKey(site) + "\t" + (marked ? "found" : "missed")));
        result.sizes().forEach((asset, stated) -> lines.add(sizeKey(asset) + "\t" + (stated ? "found" : "missed")));
        final List<String> out = new ArrayList<>();
        out.add("# Outcomes of the reference CBOM's expected assets in cryptid's CBOM: site, asset, found or missed;");
        out.add("# and, as \"reached\", whether a site known to be reached is marked so;");
        out.add("# as \"size\", whether a size the code fixes is stated.");
        out.add("# Written by the end-to-end test with -Dreference.updateBaseline=true; see docs/reference-cbom.md.");
        out.addAll(lines);
        Files.write(baseline, out);
    }
}
