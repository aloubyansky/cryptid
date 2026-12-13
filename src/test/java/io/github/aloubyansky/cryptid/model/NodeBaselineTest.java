package io.github.aloubyansky.cryptid.model;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Stream;

import org.bouncycastle.crypto.engines.AESEngine;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.ibm.mapper.model.INode;

import io.github.aloubyansky.cryptid.bytecode.Analyzer;
import io.github.aloubyansky.cryptid.bytecode.Flow;
import io.github.aloubyansky.cryptid.bytecode.JarCache;
import io.github.aloubyansky.cryptid.bytecode.Types;
import io.github.aloubyansky.cryptid.detection.CryptoEventDetector;
import io.github.aloubyansky.cryptid.detection.Finding;
import io.github.aloubyansky.cryptid.scan.FixtureSupport;
import io.github.aloubyansky.cryptid.spec.CryptoApiMatcher;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs;

/**
 * Checks the nodes each call site gives, every one with the path to it from its finding's root,
 * against a checked-in baseline, {@code src/test/resources/node-baseline.tsv}: a node lost or new,
 * on sonar-cryptography's Java fixtures and Bouncy Castle's provider JAR, fails the test with the
 * differences listed, losses first. Run with {@code -Dnodes.updateBaseline=true} to rewrite the
 * baseline after a deliberate change, then read its diff before committing it with the change.
 *
 * <p>
 * It replaces the equivalence tests against sonar-cryptography's rule engine, which checked the
 * same corpus for nodes the rules gave and the specs lost (technical debt review, item 5).
 */
class NodeBaselineTest {

    private static final Path FIXTURES = Path.of("src/test/resources/sonar-cryptography-fixtures");
    private static final Path BASELINE = Path.of("src/test/resources/node-baseline.tsv");
    private static final String HEADER = "# unit\tcalling method:line called method\tpath from the finding's root\tnode  (NodeBaselineTest baseline)";

    @TempDir
    Path work;

    @Test
    void nodesMatchBaseline() throws Exception {
        final CryptoApiMatcher matcher = new CryptoApiMatcher(CryptoApiSpecs.load());
        final CryptoAssetModeler modeler = new CryptoAssetModeler();
        final List<String> lines = new ArrayList<>();

        int unit = 0;
        final String classpath = System.getProperty("java.class.path");
        try (Stream<Path> s = Files.walk(FIXTURES)) {
            for (Path src : s.filter(f -> f.toString().endsWith(".java")).sorted().toList()) {
                final Path classes = work.resolve("classes-" + unit);
                if (FixtureSupport.compile(List.of(src), work.resolve("src-" + unit++), classes, classpath) != null) {
                    continue;
                }
                final Analyzer analyzer = new Analyzer();
                analyzer.addClasses(classes);
                final Types types = new Types(getClass().getClassLoader());
                types.addClasses(classes);
                collect(FIXTURES.relativize(src).toString().replace('\\', '/'), analyzer.analyze(), matcher, types, modeler,
                        lines);
            }
        }
        final Path bcprov = Path.of(AESEngine.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        try (JarCache jars = new JarCache()) {
            final Analyzer analyzer = new Analyzer();
            analyzer.addJar(bcprov, jars);
            collect("bcprov", analyzer.analyze(), matcher, new Types(getClass().getClassLoader()), modeler, lines);
        }
        lines.sort(null);

        if (Boolean.getBoolean("nodes.updateBaseline")) {
            final List<String> out = new ArrayList<>(lines.size() + 1);
            out.add(HEADER);
            out.addAll(lines);
            Files.write(BASELINE, out);
            System.out.println(lines.size() + " nodes written to " + BASELINE);
            return;
        }

        final List<String> baseline = new ArrayList<>();
        for (String line : Files.readAllLines(BASELINE)) {
            if (!line.startsWith("#") && !line.isBlank()) {
                baseline.add(line);
            }
        }
        final List<String> lost = difference(baseline, lines);
        final List<String> added = difference(lines, baseline);
        final StringBuilder report = new StringBuilder();
        report.append(String.format("nodes %d, baseline %d: lost %d, new %d", lines.size(), baseline.size(), lost.size(),
                added.size()));
        list(report, "lost", lost);
        list(report, "new", added);
        if (!lost.isEmpty() || !added.isEmpty()) {
            report.append("\nIf the change is meant, rerun with -Dnodes.updateBaseline=true and review the baseline's diff.");
        }
        System.out.println(report);
        assertTrue(lost.isEmpty() && added.isEmpty(), report.toString());
    }

    private static void collect(String unit, List<Analyzer.MethodResult> methods, CryptoApiMatcher matcher, Types types,
            CryptoAssetModeler modeler, List<String> lines) {
        final CryptoEventDetector detector = new CryptoEventDetector(matcher, types, null, Flow.of(null));
        for (Analyzer.MethodResult m : methods) {
            for (Finding f : detector.detect(m)) {
                final String site = unit + "\t" + m.method().substring(0, m.method().indexOf('(')) + ":" + f.call().line() + " "
                        + f.call().name() + "\t";
                for (INode node : modeler.process(f.event())) {
                    flatten(site, "", node, lines);
                }
            }
        }
    }

    /** A line for the node and each node below it, with the path of kinds and values leading to it. */
    private static void flatten(String site, String path, INode node, List<String> lines) {
        final String here = node.getKind().getSimpleName() + "=" + node.asString();
        lines.add(site + (path.isEmpty() ? "/" : path) + "\t" + here);
        if (node.hasChildren()) {
            final String below = path + "/" + here;
            node.getChildren().values().stream()
                    .sorted(Comparator.comparing((INode c) -> c.getKind().getSimpleName()).thenComparing(INode::asString))
                    .forEach(c -> flatten(site, below, c, lines));
        }
    }

    /** The lines of one sorted list the other hasn't, as many times as it has them more. */
    private static List<String> difference(List<String> from, List<String> minus) {
        final Map<String, Integer> counts = new TreeMap<>();
        for (String l : minus) {
            counts.merge(l, 1, Integer::sum);
        }
        final List<String> out = new ArrayList<>();
        for (String l : from) {
            final Integer c = counts.get(l);
            if (c == null || c == 0) {
                out.add(l);
            } else {
                counts.put(l, c - 1);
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
