package io.github.aloubyansky.cryptid;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

/**
 * Enforces the one-way package layering of {@code src/main/java} so cycles and misplaced
 * dependencies don't creep back in.
 */
class PackageBoundariesTest {

    private static final Path MAIN_JAVA = Path.of("src/main/java");
    private static final Path CRYPTID_ROOT = MAIN_JAVA.resolve("io/github/aloubyansky/cryptid");
    private static final Pattern IMPORT = Pattern.compile(
            "^import\\s+(?:static\\s+)?io\\.github\\.aloubyansky\\.(cryptid(?:\\.[a-z0-9_]+)*)\\.");

    private static final Map<String, Set<String>> ALLOWED = Map.ofEntries(
            Map.entry("cryptid", Set.of("cryptid.analysis", "cryptid.spec")),
            Map.entry("cryptid.cli", Set.of("cryptid", "cryptid.cyclonedx", "cryptid.util")),
            Map.entry("cryptid.cyclonedx", Set.of("cryptid", "cryptid.spec")),
            Map.entry("cryptid.analysis",
                    Set.of("cryptid", "cryptid.bytecode", "cryptid.detection", "cryptid.jca", "cryptid.program",
                            "cryptid.reach", "cryptid.scan", "cryptid.spec", "cryptid.util")),
            Map.entry("cryptid.scan", Set.of("cryptid", "cryptid.bytecode", "cryptid.detection", "cryptid.jca", "cryptid.model",
                    "cryptid.program", "cryptid.spec")),
            Map.entry("cryptid.model", Set.of("cryptid", "cryptid.detection", "cryptid.spec")),
            Map.entry("cryptid.detection",
                    Set.of("cryptid", "cryptid.bytecode", "cryptid.jca", "cryptid.program", "cryptid.spec")),
            Map.entry("cryptid.jca", Set.of("cryptid", "cryptid.bytecode", "cryptid.program", "cryptid.reach", "cryptid.spec",
                    "cryptid.util")),
            Map.entry("cryptid.reach", Set.of("cryptid", "cryptid.program", "cryptid.spec")),
            Map.entry("cryptid.spec", Set.of("cryptid", "cryptid.bytecode", "cryptid.program")),
            Map.entry("cryptid.bytecode", Set.of("cryptid", "cryptid.program", "cryptid.util")),
            // read without interpreting: nothing of the values
            Map.entry("cryptid.program", Set.of("cryptid", "cryptid.util")),
            // of use to any package, so nothing of cryptid
            Map.entry("cryptid.util", Set.of()));

    @Test
    void packageDependenciesRespectLayering() throws IOException {
        final Map<String, Set<String>> violations = new TreeMap<>();
        try (Stream<Path> files = Files.walk(CRYPTID_ROOT)) {
            for (Path file : files.filter(p -> p.toString().endsWith(".java")).sorted().toList()) {
                final Path rel = CRYPTID_ROOT.relativize(file.getParent());
                final String pkg = rel.toString().isEmpty() ? "cryptid"
                        : "cryptid." + rel.toString().replace('/', '.');
                final Set<String> allowed = ALLOWED.get(pkg);
                assertTrue(allowed != null, "Unlisted package: " + pkg);
                for (String line : Files.readAllLines(file)) {
                    final Matcher m = IMPORT.matcher(line);
                    if (m.find()) {
                        final String target = m.group(1);
                        if (!target.equals(pkg) && !allowed.contains(target)) {
                            violations.computeIfAbsent(pkg + " -> " + target, k -> new TreeSet<>())
                                    .add(file.getFileName().toString());
                        }
                    }
                }
            }
        }
        assertEquals(Map.of(), violations, "Disallowed cross-package imports");
    }

    @Test
    void noSonarSourcesInMain() {
        assertTrue(Files.notExists(MAIN_JAVA.resolve("org/sonar")),
                "src/main/java must not ship org.sonar.* stand-in classes");
    }

    @Test
    void sonarCryptographyConfinedToModel() throws IOException {
        final Set<String> outsideModel = new TreeSet<>();
        try (Stream<Path> files = Files.walk(CRYPTID_ROOT)) {
            for (Path file : files.filter(p -> p.toString().endsWith(".java")).sorted().toList()) {
                final Path rel = CRYPTID_ROOT.relativize(file.getParent());
                final String pkg = rel.toString().isEmpty() ? "cryptid"
                        : "cryptid." + rel.toString().replace('/', '.');
                if ("cryptid.model".equals(pkg)) {
                    continue;
                }
                for (String line : Files.readAllLines(file)) {
                    if (line.startsWith("import com.ibm.") || line.startsWith("import static com.ibm.")) {
                        outsideModel.add(pkg + "/" + file.getFileName());
                        break;
                    }
                }
            }
        }
        assertEquals(Set.of(), outsideModel, "com.ibm.* imports must be confined to cryptid.model");
    }
}
