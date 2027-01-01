package io.github.aloubyansky.cryptid.scan;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.bouncycastle.crypto.engines.AESEngine;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.aloubyansky.cryptid.Limit;
import io.github.aloubyansky.cryptid.bytecode.Analyzer;
import io.github.aloubyansky.cryptid.bytecode.CallIndex;
import io.github.aloubyansky.cryptid.bytecode.Flow;
import io.github.aloubyansky.cryptid.bytecode.MethodResult;
import io.github.aloubyansky.cryptid.bytecode.MethodSource;
import io.github.aloubyansky.cryptid.detection.CryptoDetector;
import io.github.aloubyansky.cryptid.detection.Finding;
import io.github.aloubyansky.cryptid.detection.Findings;
import io.github.aloubyansky.cryptid.model.AlgorithmCatalog;
import io.github.aloubyansky.cryptid.model.CryptoAssetModeler;
import io.github.aloubyansky.cryptid.model.StatedAssets;
import io.github.aloubyansky.cryptid.model.TranslatedAlgorithms;
import io.github.aloubyansky.cryptid.program.ClassInfo;
import io.github.aloubyansky.cryptid.program.JarCache;
import io.github.aloubyansky.cryptid.program.Types;
import io.github.aloubyansky.cryptid.spec.CryptoApiMatcher;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs;
import io.github.aloubyansky.cryptid.spec.RegistryNames;

/**
 * Checks the assets findings state, at each of their places, with their properties and what they
 * depend on, against a checked-in baseline, {@code src/test/resources/asset-baseline.tsv}: one lost
 * or new, on sonar-cryptography's Java fixtures and Bouncy Castle's provider JAR, fails the test with
 * the differences listed, losses first. Run with {@code -Dassets.updateBaseline=true} to rewrite the
 * baseline after a deliberate change, then read its diff before committing it with the change.
 *
 * <p>
 * The fixtures say what they expect, {@code // Noncompliant {{(BlockCipher) AES-128-GCM}}}: a name
 * not stated there, or up to three lines earlier, as javac records no line for a constructor call
 * continuing on the next lines, is in the baseline as {@code expected}. Not each is a gap: the
 * names are sonar-cryptography's, e.g. {@code TLSv1.2} for what is {@code TLS} of version 1.2 here.
 */
class AssetBaselineTest {

    private static final Path FIXTURES = Path.of("src/test/resources/sonar-cryptography-fixtures");
    private static final Path BASELINE = Path.of("src/test/resources/asset-baseline.tsv");
    private static final String HEADER = "# unit\tplace\tasset\tproperties\tdepends on  (AssetBaselineTest baseline)";
    /** Fixtures in this directory reference each other and are compiled together. */
    private static final String COMPILED_TOGETHER = "crossfile";

    @TempDir
    Path work;

    private CryptoApiMatcher matcher;
    private final List<String> lines = new ArrayList<>();

    @Test
    void assetsMatchBaseline() throws Exception {
        matcher = new CryptoApiMatcher(CryptoApiSpecs.load());
        final AlgorithmCatalog catalog = new TranslatedAlgorithms(new CryptoAssetModeler(), RegistryNames.NONE);
        int n = 0;
        for (List<Path> unit : units()) {
            fixtures(unit, n++, catalog);
        }
        final Path bcprov = Path.of(AESEngine.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        try (JarCache jars = new JarCache()) {
            final Analyzer analyzer = new Analyzer();
            analyzer.addJar(bcprov, jars);
            final Types types = new Types(getClass().getClassLoader());
            for (StatedAssets stated : state(analyzer.analyze(), types, Flow.of(null), catalog)) {
                add("bcprov", stated);
            }
        }
        lines.sort(null);

        if (Boolean.getBoolean("assets.updateBaseline")) {
            final List<String> out = new ArrayList<>(lines.size() + 1);
            out.add(HEADER);
            out.addAll(lines);
            Files.write(BASELINE, out);
            System.out.println(lines.size() + " lines written to " + BASELINE);
            return;
        }
        final List<String> baseline = Files.readAllLines(BASELINE).stream().filter(l -> !l.startsWith("#")).toList();
        final List<String> lost = difference(baseline, lines);
        final List<String> added = difference(lines, baseline);
        final StringBuilder report = new StringBuilder(String.format("assets %d, baseline %d: lost %d, new %d",
                lines.size(), baseline.size(), lost.size(), added.size()));
        list(report, "lost", lost);
        list(report, "new", added);
        if (!lost.isEmpty() || !added.isEmpty()) {
            report.append("\nIf the change is meant, rerun with -Dassets.updateBaseline=true and review the baseline's diff.");
        }
        System.out.println(report);
        assertTrue(lost.isEmpty() && added.isEmpty(), report.toString());
    }

    /** The compilation units: one per fixture, and one for those compiled together. */
    private static List<List<Path>> units() throws IOException {
        final List<Path> together = new ArrayList<>();
        final List<List<Path>> units = new ArrayList<>();
        try (Stream<Path> s = Files.walk(FIXTURES)) {
            for (Path p : s.filter(f -> f.toString().endsWith(".java")).sorted().toList()) {
                if (FIXTURES.relativize(p).startsWith(COMPILED_TOGETHER)) {
                    together.add(p);
                } else {
                    units.add(List.of(p));
                }
            }
        }
        units.add(together);
        return units;
    }

    private void fixtures(List<Path> sources, int n, AlgorithmCatalog catalog) throws IOException {
        final String unit = sources.size() > 1 ? COMPILED_TOGETHER
                : FIXTURES.relativize(sources.get(0)).toString().replace('\\', '/');
        final Path classes = work.resolve("classes-" + n);
        if (FixtureSupport.compile(sources, work.resolve("src-" + n), classes, System.getProperty("java.class.path")) != null) {
            lines.add(unit + "\tnot compiled");
            return;
        }
        final Analyzer analyzer = new Analyzer();
        analyzer.addClasses(classes);
        final Types types = new Types(getClass().getClassLoader());
        types.addClasses(classes);
        final Map<String, ClassInfo> infos = analyzer.classInfos();
        final CallIndex index = new CallIndex(infos.keySet());
        index.addClasses(infos);
        final List<MethodResult> methods = index.addOnly(analyzer);
        final List<StatedAssets> stated = state(methods, types, Flow.of(index), catalog);
        stated.forEach(s -> add(unit, s));
        for (Path source : sources) {
            FixtureSupport.expected(Files.readAllLines(source)).forEach((line, messages) -> {
                for (String message : messages) {
                    if (stated.stream().noneMatch(s -> states(s, source.getFileName().toString(), line, message))) {
                        lines.add(unit + "\t" + source.getFileName() + ":" + line + "\texpected " + message);
                    }
                }
            });
        }
    }

    private List<StatedAssets> state(List<MethodResult> methods, Types types, Flow flow, AlgorithmCatalog catalog) {
        final List<StatedAssets> result = new ArrayList<>();
        for (Finding f : Findings.of(new CryptoDetector(matcher, types, null, flow), MethodSource.of(methods, types))) {
            result.add(StatedAssets.of(f, catalog, Limit.ALTERNATIVES_PER_OBJECT.defaultValue()));
        }
        return result;
    }

    /** Whether a finding states what a message, {@code (<kind>) <name>}, expects: for a key, one for the algorithm named. */
    private static boolean states(StatedAssets stated, String file, int line, String message) {
        final String name = message.substring(message.indexOf(')') + 1).trim();
        final boolean key = message.startsWith("(Key)") || message.startsWith("(SecretKey)");
        return stated.assets().stream().filter(a -> !key || a.algorithm() != null)
                .anyMatch(a -> (key ? a.algorithm() : a).content().name().equals(name) && a.places().stream()
                        .anyMatch(p -> p.at().file().endsWith(file) && p.at().line() <= line && p.at().line() >= line - 3));
    }

    /** A line for each place of each asset. */
    private void add(String unit, StatedAssets stated) {
        for (StatedAssets.Asset a : stated.assets()) {
            final String what = "\t" + text(a) + "\t" + a.content().properties() + "\t"
                    + a.dependsOn().stream().map(AssetBaselineTest::text).collect(Collectors.toCollection(TreeSet::new));
            for (StatedAssets.Place p : a.places()) {
                lines.add(unit + "\t" + p.at().file() + ":" + p.at().line() + " " + p.at().methodName() + what);
            }
        }
        for (StatedAssets.Rejected r : stated.rejected()) {
            lines.add(unit + "\t" + r.at().at().file() + ":" + r.at().at().line() + "\trejected " + r.name());
        }
    }

    private static String text(StatedAssets.Asset a) {
        final StringBuilder sb = new StringBuilder(a.toString());
        for (StatedAssets.Suite s : a.suites()) {
            sb.append(' ').append(s.name());
        }
        return sb.toString();
    }

    /** The lines of one sorted list the other hasn't, as many times as it has them more. */
    private static List<String> difference(List<String> from, List<String> minus) {
        final Map<String, Integer> counts = new TreeMap<>();
        minus.forEach(l -> counts.merge(l, 1, Integer::sum));
        final List<String> out = new ArrayList<>();
        for (String l : from) {
            if (counts.merge(l, -1, Integer::sum) < 0) {
                out.add(l);
            }
        }
        return out;
    }

    private static void list(StringBuilder report, String what, List<String> lines) {
        if (!lines.isEmpty()) {
            report.append("\n").append(what).append(":");
            lines.stream().limit(50).forEach(l -> report.append("\n  ").append(l));
            if (lines.size() > 50) {
                report.append("\n  ... ").append(lines.size() - 50).append(" more");
            }
        }
    }
}
