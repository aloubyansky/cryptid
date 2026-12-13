package io.github.aloubyansky.cryptid.research;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Provider;
import java.security.Security;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import io.github.aloubyansky.cryptid.bytecode.JdkProviders;

/**
 * Research, roadmap step 3, provider resolution: the running JDK's providers read from its runtime
 * image ({@link JdkProviders}), compared with the services the same providers register in this
 * JVM. Services only, as {@code Type.Algorithm}; aliases aren't read yet.
 *
 * <p>
 * Off by default. Run with {@code mvn test -Dtest=JdkRegistrationsTest -Dresearch.jdk}. Writes
 * {@code target/research/jdk-registrations.md}.
 */
@Tag("research")
class JdkRegistrationsTest {

    @Test
    void registrationsAgainstProviders() throws Exception {
        assumeTrue(System.getProperty("research.jdk") != null, "-Dresearch.jdk not set");
        final long start = System.nanoTime();
        final JdkProviders.Jdk jdk = JdkProviders.read(null, null);
        final long millis = (System.nanoTime() - start) / 1_000_000;

        final StringBuilder report = new StringBuilder("# The JDK's provider registrations read from its runtime image\n\n")
                .append("JDK ").append(jdk.version()).append(", read in ").append(millis).append(" ms.\n\n")
                .append("| # | Provider | Class | Services | Read | Found | Recall | Extra |\n")
                .append("| ---: | --- | --- | ---: | ---: | ---: | ---: | ---: |\n");
        final StringBuilder details = new StringBuilder();
        int n = 0;
        for (JdkProviders.Provider p : jdk.providers()) {
            n++;
            final Provider loaded = Security.getProvider(p.name());
            final Set<String> reference = loaded == null ? Set.of()
                    : loaded.getServices().stream()
                            .map(s -> (s.getType() + "." + s.getAlgorithm()).toUpperCase(Locale.ROOT))
                            .collect(Collectors.toCollection(TreeSet::new));
            final Set<String> read = p.registrations() == null ? Set.of()
                    : p.registrations().services().keySet().stream()
                            .map(k -> k.toUpperCase(Locale.ROOT)).collect(Collectors.toCollection(TreeSet::new));
            final Set<String> found = new TreeSet<>(reference);
            found.retainAll(read);
            final Set<String> missed = new TreeSet<>(reference);
            missed.removeAll(read);
            final Set<String> extra = new TreeSet<>(read);
            extra.removeAll(reference);
            report.append(
                    String.format(Locale.ROOT, "| %d | %s | `%s` | %d | %d | %d | %s | %d |%n", n, p.name(), p.className(),
                            reference.size(), read.size(), found.size(),
                            reference.isEmpty() ? "-"
                                    : String.format(Locale.ROOT, "%.1f%%", 100.0 * found.size() / reference.size()),
                            extra.size()));
            if (!missed.isEmpty() || !extra.isEmpty()) {
                details.append("\n## ").append(p.name()).append("\n\nMissed (").append(missed.size()).append("): ")
                        .append(missed.stream().limit(30).collect(Collectors.joining(", "))).append("\n\nExtra (")
                        .append(extra.size()).append("): ").append(extra.stream().limit(30).collect(Collectors.joining(", ")))
                        .append("\n\nPartial (").append(p.registrations() == null ? 0 : p.registrations().partial().size())
                        .append("): ").append(p.registrations() == null ? ""
                                : p.registrations().partial().stream().limit(20).collect(Collectors.joining(", ")))
                        .append('\n');
            }
        }
        final String text = report.append(details).toString();
        final Path out = Path.of("target", "research", "jdk-registrations.md");
        Files.createDirectories(out.getParent());
        Files.writeString(out, text);
        System.out.println(text);
    }
}
