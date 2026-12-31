package io.github.aloubyansky.cryptid.research;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Provider;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import io.github.aloubyansky.cryptid.bytecode.Analyzer;
import io.github.aloubyansky.cryptid.bytecode.CallSite;
import io.github.aloubyansky.cryptid.bytecode.MethodResult;
import io.github.aloubyansky.cryptid.jca.ProviderRegistrations;
import io.github.aloubyansky.cryptid.jca.ServiceNames;
import io.github.aloubyansky.cryptid.program.ClassInfo;
import io.github.aloubyansky.cryptid.program.JarCache;

/**
 * Research, approach 2: Bouncy Castle's provider registrations read from bcprov's
 * bytecode, compared with the providers' own service tables.
 *
 * <p>
 * The reading is the product's, {@link ProviderRegistrations}; this measures it.
 *
 * <p>
 * The reference is the key set of {@code BouncyCastleProvider} and {@code
 * BouncyCastlePQCProvider}, instantiated from the release's JAR in a class loader of its own. That
 * runs Bouncy Castle's code, which is fine for a reference in a test, and is what cryptid itself
 * never does. Attribute keys (with a space) are left out on both sides.
 *
 * <p>
 * Off by default. Run with {@code mvn test -Dtest=BcRegistrationsTest -Dresearch.bc}, and
 * {@code -Dresearch.bc.releases=1.85,1.87} to choose releases (default: all). Writes {@code
 * target/research/bc-registrations.md}.
 */
@Tag("research")
class BcRegistrationsTest {

    private static final Map<String, String> SIGNATURE_ALIASES = new TreeMap<>(specAliases());
    private static final List<String> PROVIDERS = List.of("org.bouncycastle.jce.provider.BouncyCastleProvider",
            "org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider");

    @Test
    void registrationsAgainstProviders() throws Exception {
        final String property = System.getProperty("research.bc");
        assumeTrue(property != null, "-Dresearch.bc not set");
        final Path repo = property.isBlank() || property.equals("true")
                ? Path.of(System.getProperty("user.home"), ".m2", "repository")
                : Path.of(property);
        final String only = System.getProperty("research.bc.releases");
        final Set<String> chosen = only == null || only.isBlank() ? null : Set.of(only.split(","));

        final StringBuilder report = new StringBuilder("# Bouncy Castle provider registrations read from bytecode\n\n");
        report.append(
                "| Release | Reference keys | Sinks | Keys read | Partial | Found | Recall | Extra | Precision | Time |\n")
                .append("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n");
        final StringBuilder details = new StringBuilder();
        for (BcSpecDriftTest.Release r : BcSpecDriftTest.releases(repo.resolve("org/bouncycastle"))) {
            if (chosen != null && !chosen.contains(r.version())) {
                continue;
            }
            final Path prov = r.jars().get(0);
            final long start = System.nanoTime();
            final Extraction e = extract(prov);
            final long millis = (System.nanoTime() - start) / 1_000_000;
            final Set<String> reference = reference(prov);

            final Set<String> read = upper(e.keys);
            final Set<String> found = new TreeSet<>(reference);
            found.retainAll(read);
            final Set<String> missed = new TreeSet<>(reference);
            missed.removeAll(read);
            final Set<String> extra = new TreeSet<>(read);
            extra.removeAll(reference);
            report.append(String.format(Locale.ROOT, "| %s | %d | %d | %d | %d | %d | %.1f%% | %d | %.1f%% | %.1f s |%n",
                    r.version(), reference.size(), e.sinks, read.size(), e.partial.size(), found.size(),
                    100.0 * found.size() / reference.size(), extra.size(), 100.0 * found.size() / Math.max(1, read.size()),
                    millis / 1000.0));

            details.append("\n## ").append(r.version()).append("\n\n");
            details.append("The former `bc-signature-aliases` table against the aliases read:\n\n");
            int agree = 0;
            for (Map.Entry<String, String> a : SIGNATURE_ALIASES.entrySet()) {
                final String from = resolve(e.aliases, "SIGNATURE", a.getKey());
                final String to = resolve(e.aliases, "SIGNATURE", a.getValue());
                final boolean same = from.equals(to) && read.contains("SIGNATURE." + from);
                agree += same ? 1 : 0;
                details.append("- `").append(a.getKey()).append("` -> `").append(a.getValue()).append("`: services `")
                        .append(from).append("`, `").append(to).append('`').append(same ? "" : " **differ**").append('\n');
            }
            details.append("\n").append(agree).append(" of ").append(SIGNATURE_ALIASES.size())
                    .append(" table entries name the same registered service on both sides.\n");
            details.append("\nAliases read: ").append(e.aliases.size()).append(", ambiguous: ")
                    .append(e.aliases.values().stream().filter(x -> x.contains("|")).count()).append("\n\n");
            e.aliases.entrySet().stream().filter(x -> x.getValue().contains("|")).limit(40)
                    .forEach(x -> details.append("- `").append(x.getKey()).append("` -> `").append(x.getValue()).append("`\n"));
            details.append('\n');
            details.append("Missed by type: ").append(byType(missed)).append("\n\n");
            details.append("Extra by type: ").append(byType(extra)).append("\n\n");
            sample(details, "Missed", missed);
            sample(details, "Extra", extra);
            details.append("Partial keys by outermost method:\n\n");
            e.partialAt.entrySet().stream().sorted(Map.Entry.<String, Integer> comparingByValue().reversed()).limit(40)
                    .forEach(x -> details.append("- ").append(x.getValue()).append(" `").append(x.getKey()).append("`\n"));
            details.append('\n');
            sample(details, "Partial (unresolved parts as ?)", e.partial);
        }
        final String text = report.append(details).toString();
        final Path out = Path.of("target", "research", "bc-registrations.md");
        Files.createDirectories(out.getParent());
        Files.writeString(out, text);
        System.out.println(text.substring(0, text.indexOf("\n## ")));
        System.out.println("Written to " + out.toAbsolutePath());
    }

    /** The service a name stands for: aliases followed, upper case. */
    private static String resolve(Map<String, String> aliases, String type, String name) {
        String n = name.toUpperCase(Locale.ROOT);
        for (int i = 0; i < 8; i++) {
            final String target = aliases.get("ALG.ALIAS." + type + "." + n);
            if (target == null || target.contains("|") || target.equalsIgnoreCase(n)) {
                break;
            }
            n = target.toUpperCase(Locale.ROOT);
        }
        return n;
    }

    /**
     * The table cryptid's specs kept by hand until 2026-11-30, {@code bc-signature-aliases}: the
     * names the mappers don't read, to names of the same services they do. Since then such names
     * are read from the providers' registrations ({@code ServiceNames}); kept here as the record of
     * what the reading has to give.
     */
    private static Map<String, String> specAliases() {
        return Map.ofEntries(
                Map.entry("MD2WITHRSAENCRYPTION", "MD2withRSA"),
                Map.entry("MD5WITHRSAENCRYPTION", "MD5withRSA"),
                Map.entry("RIPEMD160WITHRSAENCRYPTION", "RIPEMD160withRSA"),
                Map.entry("SHA1WITHRSAANDMGF1", "SHA1WITHRSASSA-PSS"),
                Map.entry("SHA1WITHRSAENCRYPTION", "SHA1withRSA"),
                Map.entry("SHA224WITHRSAANDMGF1", "SHA224WITHRSASSA-PSS"),
                Map.entry("SHA224WITHRSAENCRYPTION", "SHA224withRSA"),
                Map.entry("SHA256WITHRSAANDMGF1", "SHA256WITHRSASSA-PSS"),
                Map.entry("SHA256WITHRSAENCRYPTION", "SHA256withRSA"),
                Map.entry("SHA384WITHRSAANDMGF1", "SHA384WITHRSASSA-PSS"),
                Map.entry("SHA384WITHRSAENCRYPTION", "SHA384withRSA"),
                Map.entry("SHA512WITHRSAANDMGF1", "SHA512WITHRSASSA-PSS"),
                Map.entry("SHA512WITHRSAENCRYPTION", "SHA512withRSA"));
    }

    private static void sample(StringBuilder b, String title, Set<String> keys) {
        b.append(title).append(" (").append(keys.size()).append("), first 40:\n\n");
        keys.stream().limit(Integer.getInteger("research.bc.sample", 40)).forEach(k -> b.append("- `").append(k).append("`\n"));
        b.append('\n');
    }

    /** {@code Cipher: 12, Alg.Alias.Cipher: 30, ...}. */
    private static String byType(Set<String> keys) {
        final Map<String, Long> counts = keys.stream().collect(Collectors.groupingBy(k -> {
            final String rest = k.startsWith("ALG.ALIAS.") ? k.substring("ALG.ALIAS.".length()) : k;
            final int dot = rest.indexOf('.');
            final String type = dot < 0 ? rest : rest.substring(0, dot);
            return (k.startsWith("ALG.ALIAS.") ? "Alg.Alias." : "") + type;
        }, TreeMap::new, Collectors.counting()));
        return counts.entrySet().stream().map(c -> c.getKey() + " " + c.getValue()).collect(Collectors.joining(", "));
    }

    private static Set<String> upper(Collection<String> keys) {
        return keys.stream().filter(k -> !k.contains(" ")).map(k -> k.toUpperCase(Locale.ROOT))
                .collect(Collectors.toCollection(TreeSet::new));
    }

    /** The providers' keys, from instances loaded from the JAR alone. */
    private static Set<String> reference(Path prov) throws Exception {
        final Set<String> keys = new TreeSet<>();
        try (URLClassLoader loader = new URLClassLoader(new URL[] { prov.toUri().toURL() },
                ClassLoader.getPlatformClassLoader())) {
            for (String name : PROVIDERS) {
                final Provider p;
                try {
                    p = (Provider) Class.forName(name, true, loader).getDeclaredConstructor().newInstance();
                } catch (ClassNotFoundException ex) {
                    continue;
                }
                for (Object k : p.keySet()) {
                    keys.add(k.toString());
                }
            }
        }
        return upper(keys);
    }

    /** What reading the JAR gives: the product's reading, and the analyzed JAR for the bridge. */
    static final class Extraction {
        int sinks;
        final Set<String> keys = new TreeSet<>();
        final Set<String> partial = new TreeSet<>();
        /** The outermost method of each evaluation giving a partial key, with counts. */
        final Map<String, Integer> partialAt = new TreeMap<>();
        final Map<String, String> aliases = new TreeMap<>();
        /** Service key, as read -> the class names registered for it. */
        final Map<String, Set<String>> services = new TreeMap<>();
        /** The analyzed JAR. */
        Program program;
    }

    static Extraction extract(Path jar) {
        final Analyzer analyzer = new Analyzer();
        try (JarCache cache = new JarCache()) {
            analyzer.addJar(jar, cache);
            analyzer.recordGuards();
            final List<MethodResult> results = analyzer.analyze();
            final ProviderRegistrations.Registrations r = ProviderRegistrations.read(results, analyzer.classInfos());
            final Extraction e = new Extraction();
            e.sinks = r.sinks();
            e.keys.addAll(r.keys());
            e.partial.addAll(r.partial());
            e.partialAt.putAll(r.partialAt());
            e.aliases.putAll(r.aliases());
            e.services.putAll(r.services());
            e.program = new Program(results, analyzer.classInfos());
            return e;
        }
    }

    /** The analyzed JAR's call sites and classes, for the bridge. */
    static final class Program {

        final List<CallSite> calls = new ArrayList<>();
        final Map<String, ClassInfo> classes;
        private final Map<String, Set<String>> supertypes = new HashMap<>();

        Program(List<MethodResult> results, Map<String, ClassInfo> classes) {
            this.classes = classes;
            results.forEach(m -> calls.addAll(m.calls()));
        }

        boolean isSubtype(String type, String supertype) {
            return supertypes.computeIfAbsent(type, t -> {
                final Set<String> result = new LinkedHashSet<>();
                final List<String> todo = new ArrayList<>(List.of(t));
                while (!todo.isEmpty()) {
                    final String x = todo.remove(todo.size() - 1);
                    final ClassInfo ci = classes.get(x);
                    if (result.add(x) && ci != null) {
                        if (ci.superclass() != null) {
                            todo.add(ci.superclass());
                        }
                        todo.addAll(ci.interfaces());
                    }
                }
                return result;
            }).contains(supertype);
        }
    }
}
