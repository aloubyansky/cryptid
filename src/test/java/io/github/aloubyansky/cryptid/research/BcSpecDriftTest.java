package io.github.aloubyansky.cryptid.research;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.io.InputStream;
import java.lang.constant.ClassDesc;
import java.lang.constant.MethodTypeDesc;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import io.github.aloubyansky.cryptid.bytecode.JarCache;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.ApiSpec;
import io.smallrye.classfile.ClassFile;
import io.smallrye.classfile.ClassModel;
import io.smallrye.classfile.MethodModel;

/**
 * Research, roadmap step 3b, approach 1: how many of the Bouncy Castle entries of
 * {@code crypto-api-specs.yaml} match each Bouncy Castle release, to see how fast hand-maintained
 * specs drift.
 *
 * <p>
 * An entry matches a release when its owner class is in the release's bcprov, bcpkix or bcutil
 * JAR and its method is declared there or inherited, with the same parameter types; a constructor
 * must be declared by the owner itself. Nothing is loaded: the class files are read.
 *
 * <p>
 * Off by default. Run with {@code mvn test -Dtest=BcSpecDriftTest -Dresearch.bc} (the local
 * repository is {@code ~/.m2/repository}, or the path given as the property's value). The
 * releases are the {@code bcprov-jdk18on} versions found there. It writes
 * {@code target/research/bc-spec-drift.md}.
 */
@Tag("research")
class BcSpecDriftTest {

    private static final Pattern RELEASE = Pattern.compile("1\\.(\\d+)(?:\\.(\\d+))?");
    private static final List<String> ARTIFACTS = List.of("bcprov", "bcpkix", "bcutil");

    /** Why an entry doesn't match a release. */
    enum Miss {
        CLASS,
        METHOD
    }

    record Release(String version, List<Path> jars) {
    }

    @Test
    void specsAgainstReleases() throws IOException {
        final String property = System.getProperty("research.bc");
        assumeTrue(property != null, "-Dresearch.bc not set");
        final Path repo = property.isBlank() || property.equals("true")
                ? Path.of(System.getProperty("user.home"), ".m2", "repository")
                : Path.of(property);
        final List<Release> releases = releases(repo.resolve("org/bouncycastle"));
        assumeTrue(!releases.isEmpty(), "no bcprov-jdk18on releases in " + repo);

        final List<ApiSpec> specs = CryptoApiSpecs.load().apis().stream()
                .filter(s -> s.api().startsWith("org.bouncycastle."))
                .toList();

        // entry -> release -> miss, absent when it matches
        final Map<String, Map<String, Miss>> misses = new LinkedHashMap<>();
        // entry -> release -> classes elsewhere with the owner's simple name, where the owner is missing
        final Map<String, Map<String, Set<String>>> sameName = new LinkedHashMap<>();
        // entry -> release -> the entry with classes mapped by simple name, where that matches
        final Map<String, Map<String, String>> bridged = new LinkedHashMap<>();
        try (JarCache cache = new JarCache()) {
            for (Release r : releases) {
                final ReleaseClasses classes = new ReleaseClasses(cache, r.jars());
                for (ApiSpec s : specs) {
                    final Optional<Miss> miss = classes.match(s.api());
                    misses.computeIfAbsent(s.api(), k -> new LinkedHashMap<>());
                    if (miss.isPresent()) {
                        misses.get(s.api()).put(r.version(), miss.get());
                        if (miss.get() == Miss.CLASS) {
                            final Set<String> moved = classes.withSimpleName(simpleName(owner(s.api())));
                            if (!moved.isEmpty()) {
                                sameName.computeIfAbsent(s.api(), k -> new LinkedHashMap<>()).put(r.version(), moved);
                            }
                            classes.bridge(s.api()).ifPresent(
                                    a -> bridged.computeIfAbsent(s.api(), k -> new LinkedHashMap<>()).put(r.version(), a));
                        }
                    }
                }
            }
        }

        final String report = report(releases, specs, misses, sameName, bridged);
        final Path out = Path.of("target", "research", "bc-spec-drift.md");
        Files.createDirectories(out.getParent());
        Files.writeString(out, report);
        System.out.println(report.substring(0, report.indexOf("\n## ")));
        System.out.println("Written to " + out.toAbsolutePath());
    }

    private static String report(List<Release> releases, List<ApiSpec> specs, Map<String, Map<String, Miss>> misses,
            Map<String, Map<String, Set<String>>> sameName, Map<String, Map<String, String>> bridged) {
        final StringBuilder b = new StringBuilder();
        b.append("# Bouncy Castle spec entries against releases\n\n");
        b.append(specs.size()).append(" entries of crypto-api-specs.yaml name a Bouncy Castle API.\n\n");
        b.append("Misses: *dropped*, the entry matched an earlier release; *later*, it matches a later one only;"
                + " *never*, it matches no release. *Same name*: of the misses with the owner class missing,"
                + " those whose simple name a class of that release has. *Bridged*: of those, the entries"
                + " that match with the owner and each missing parameter type replaced by the one class of the"
                + " release with its simple name.\n\n");
        b.append("| Release | Match | Class missing | Method missing | Dropped | Later | Never | Same name | Bridged |\n"
                + "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n");
        for (int i = 0; i < releases.size(); i++) {
            final String v = releases.get(i).version();
            final List<String> before = releases.subList(0, i).stream().map(Release::version).toList();
            long cls = 0, mth = 0, dropped = 0, later = 0, never = 0, same = 0, bridges = 0;
            for (ApiSpec s : specs) {
                final Map<String, Miss> m = misses.get(s.api());
                final Miss miss = m.get(v);
                if (miss == null) {
                    continue;
                }
                if (miss == Miss.CLASS) {
                    cls++;
                    final Map<String, Set<String>> moved = sameName.get(s.api());
                    if (moved != null && moved.containsKey(v)) {
                        same++;
                    }
                    final Map<String, String> bridge = bridged.get(s.api());
                    if (bridge != null && bridge.containsKey(v)) {
                        bridges++;
                    }
                } else {
                    mth++;
                }
                if (m.size() == releases.size()) {
                    never++;
                } else if (before.stream().anyMatch(w -> !m.containsKey(w))) {
                    dropped++;
                } else {
                    later++;
                }
            }
            b.append("| ").append(v).append(" | ").append(specs.size() - cls - mth).append(" | ").append(cls)
                    .append(" | ").append(mth).append(" | ").append(dropped).append(" | ").append(later)
                    .append(" | ").append(never).append(" | ").append(same).append(" | ").append(bridges).append(" |\n");
        }

        // spans: the releases an entry matches, as runs
        final Map<String, List<String>> bySpan = new TreeMap<>();
        for (ApiSpec s : specs) {
            final String span = span(releases, misses.get(s.api()));
            if (!span.equals("all")) {
                bySpan.computeIfAbsent(span, k -> new ArrayList<>()).add(s.api());
            }
        }
        b.append("\n## Entries not matching every release, by the releases they match\n");
        for (Map.Entry<String, List<String>> e : bySpan.entrySet()) {
            b.append("\n### ").append(e.getKey()).append(" (").append(e.getValue().size()).append(")\n\n");
            for (String api : e.getValue()) {
                b.append("- `").append(api).append('`');
                final Map<String, Miss> m = misses.get(api);
                final Set<Miss> kinds = new TreeSet<>(m.values());
                b.append(" — ").append(kinds.stream().map(k -> k == Miss.CLASS ? "class missing" : "method missing")
                        .collect(Collectors.joining(", ")));
                final Map<String, Set<String>> moved = sameName.get(api);
                if (moved != null) {
                    final Set<String> where = moved.values().stream().flatMap(Set::stream)
                            .collect(Collectors.toCollection(TreeSet::new));
                    b.append("; same simple name: ").append(where.stream().map(w -> "`" + w + "`")
                            .collect(Collectors.joining(", ")));
                }
                final Map<String, String> bridge = bridged.get(api);
                if (bridge != null) {
                    for (String a : new TreeSet<>(bridge.values())) {
                        final List<String> in = bridge.entrySet().stream().filter(e2 -> e2.getValue().equals(a))
                                .map(Map.Entry::getKey).toList();
                        b.append("; bridged in ").append(String.join(", ", in)).append(" to `").append(a).append('`');
                    }
                }
                b.append('\n');
            }
        }
        return b.toString();
    }

    /** The releases an entry matches, e.g. {@code all}, {@code none}, {@code 1.71–1.85}. */
    private static String span(List<Release> releases, Map<String, Miss> misses) {
        if (misses.isEmpty()) {
            return "all";
        }
        final List<String> runs = new ArrayList<>();
        int start = -1;
        for (int i = 0; i <= releases.size(); i++) {
            final boolean matches = i < releases.size() && !misses.containsKey(releases.get(i).version());
            if (matches && start < 0) {
                start = i;
            } else if (!matches && start >= 0) {
                runs.add(start == i - 1 ? releases.get(start).version()
                        : releases.get(start).version() + "–" + releases.get(i - 1).version());
                start = -1;
            }
        }
        return runs.isEmpty() ? "none" : String.join(", ", runs);
    }

    /** The releases with all three JARs, oldest first, without vendor builds. */
    static List<Release> releases(Path bc) throws IOException {
        final Path prov = bc.resolve("bcprov-jdk18on");
        if (!Files.isDirectory(prov)) {
            return List.of();
        }
        final List<Release> result = new ArrayList<>();
        try (Stream<Path> dirs = Files.list(prov)) {
            for (String v : dirs.map(p -> p.getFileName().toString()).filter(v -> RELEASE.matcher(v).matches()).toList()) {
                final List<Path> jars = ARTIFACTS.stream()
                        .map(a -> bc.resolve(a + "-jdk18on").resolve(v).resolve(a + "-jdk18on-" + v + ".jar"))
                        .toList();
                if (jars.stream().allMatch(Files::isRegularFile)) {
                    result.add(new Release(v, jars));
                }
            }
        }
        result.sort(Comparator.comparing(Release::version, BcSpecDriftTest::compareVersions));
        return result;
    }

    private static int compareVersions(String a, String b) {
        final var ma = RELEASE.matcher(a);
        final var mb = RELEASE.matcher(b);
        ma.matches();
        mb.matches();
        int c = Integer.compare(Integer.parseInt(ma.group(1)), Integer.parseInt(mb.group(1)));
        if (c != 0) {
            return c;
        }
        return Integer.compare(ma.group(2) == null ? 0 : Integer.parseInt(ma.group(2)),
                mb.group(2) == null ? 0 : Integer.parseInt(mb.group(2)));
    }

    private static String owner(String api) {
        return api.substring(0, api.indexOf('#'));
    }

    private static String simpleName(String binaryName) {
        return binaryName.substring(Math.max(binaryName.lastIndexOf('.'), binaryName.lastIndexOf('$')) + 1);
    }

    /** The classes of one release's JARs, and the JDK's. */
    private static final class ReleaseClasses {

        private final JarCache cache;
        private final List<Path> jars;
        private final Map<String, Optional<ClassModel>> models = new HashMap<>();

        ReleaseClasses(JarCache cache, List<Path> jars) {
            this.cache = cache;
            this.jars = jars;
        }

        Optional<Miss> match(String api) {
            final String owner = owner(api).replace('.', '/');
            final String rest = api.substring(api.indexOf('#') + 1);
            final String name = rest.substring(0, rest.indexOf('('));
            final String params = rest.substring(rest.indexOf('(') + 1, rest.lastIndexOf(')')).trim();
            final Optional<ClassModel> cm = model(owner);
            if (cm.isEmpty()) {
                return Optional.of(Miss.CLASS);
            }
            final List<String> expected = params.equals(CryptoApiSpecs.ANY_PARAMETERS) ? null
                    : params.isEmpty() ? List.of() : List.of(params.split(", "));
            final boolean found = name.equals("<init>")
                    ? declares(cm.get(), name, expected)
                    : inherits(cm.get(), name, expected, new TreeSet<>());
            return found ? Optional.empty() : Optional.of(Miss.METHOD);
        }

        /** The binary names of a class and all its supertypes, as far as the release and the JDK have them. */
        private Set<String> supertypeNames(String internalName) {
            final Set<String> result = new TreeSet<>();
            final List<String> todo = new ArrayList<>(List.of(internalName));
            while (!todo.isEmpty()) {
                final String n = todo.remove(todo.size() - 1);
                if (result.add(n.replace('/', '.'))) {
                    model(n).ifPresent(cm -> {
                        cm.superclass().ifPresent(c -> todo.add(c.asInternalName()));
                        cm.interfaces().forEach(c -> todo.add(c.asInternalName()));
                    });
                }
            }
            return result;
        }

        /**
         * Whether a method's parameters are matched by a spec's, as {@code CryptoApiMatcher} matches a
         * call: a class-typed parameter when the spec's type is it or one of its supertypes.
         */
        private boolean parametersMatch(List<String> expected, String descriptor) {
            if (expected == null) {
                return true;
            }
            final List<ClassDesc> actual = MethodTypeDesc.ofDescriptor(descriptor).parameterList();
            if (actual.size() != expected.size()) {
                return false;
            }
            for (int i = 0; i < expected.size(); i++) {
                final ClassDesc d = actual.get(i);
                final String name = typeName(d);
                if (name.equals(expected.get(i))) {
                    continue;
                }
                if (d.isPrimitive() || d.isArray() || !supertypeNames(name.replace('.', '/')).contains(expected.get(i))) {
                    return false;
                }
            }
            return true;
        }

        /**
         * The entry with its owner and each of its parameter types missing from the release replaced
         * by the one class of the release with the same simple name, if there is one for each and the
         * result matches.
         */
        Optional<String> bridge(String api) {
            final Optional<String> owner = unique(owner(api));
            if (owner.isEmpty()) {
                return Optional.empty();
            }
            final String rest = api.substring(api.indexOf('#') + 1);
            final String name = rest.substring(0, rest.indexOf('('));
            final String params = rest.substring(rest.indexOf('(') + 1, rest.lastIndexOf(')')).trim();
            final List<String> mapped = new ArrayList<>();
            if (!params.isEmpty() && !params.equals(CryptoApiSpecs.ANY_PARAMETERS)) {
                for (String p : params.split(", ")) {
                    String element = p;
                    String dims = "";
                    while (element.endsWith("[]")) {
                        element = element.substring(0, element.length() - 2);
                        dims += "[]";
                    }
                    if (element.contains(".") && model(element.replace('.', '/')).isEmpty()) {
                        final Optional<String> m = unique(element);
                        if (m.isEmpty()) {
                            return Optional.empty();
                        }
                        element = m.get();
                    }
                    mapped.add(element + dims);
                }
            }
            final String result = owner.get() + "#" + name + "("
                    + (params.equals(CryptoApiSpecs.ANY_PARAMETERS) ? params : String.join(", ", mapped)) + ")";
            return match(result).isEmpty() ? Optional.of(result) : Optional.empty();
        }

        private Optional<String> unique(String binaryName) {
            final Set<String> candidates = withSimpleName(simpleName(binaryName));
            return candidates.size() == 1 ? Optional.of(candidates.iterator().next()) : Optional.empty();
        }

        Set<String> withSimpleName(String simple) {
            final Set<String> result = new TreeSet<>();
            for (Path jar : jars) {
                for (String n : cache.classNames(jar)) {
                    if (simpleName(n.replace('/', '.')).equals(simple)) {
                        result.add(n.replace('/', '.'));
                    }
                }
            }
            return result;
        }

        private boolean inherits(ClassModel cm, String name, List<String> expected, Set<String> seen) {
            if (!seen.add(cm.thisClass().asInternalName())) {
                return false;
            }
            if (declares(cm, name, expected)) {
                return true;
            }
            final List<String> supers = new ArrayList<>();
            cm.superclass().ifPresent(c -> supers.add(c.asInternalName()));
            cm.interfaces().forEach(c -> supers.add(c.asInternalName()));
            for (String s : supers) {
                final Optional<ClassModel> sm = model(s);
                if (sm.isPresent() && inherits(sm.get(), name, expected, seen)) {
                    return true;
                }
            }
            return false;
        }

        private boolean declares(ClassModel cm, String name, List<String> expected) {
            for (MethodModel mm : cm.methods()) {
                if (mm.methodName().stringValue().equals(name) && parametersMatch(expected, mm.methodType().stringValue())) {
                    return true;
                }
            }
            return false;
        }

        private Optional<ClassModel> model(String internalName) {
            return models.computeIfAbsent(internalName, n -> {
                byte[] bytes = null;
                for (Path jar : jars) {
                    bytes = cache.read(jar, n);
                    if (bytes != null) {
                        break;
                    }
                }
                if (bytes == null && n.startsWith("java/")) {
                    try (InputStream in = ClassLoader.getSystemResourceAsStream(n + ".class")) {
                        bytes = in == null ? null : in.readAllBytes();
                    } catch (IOException e) {
                        bytes = null;
                    }
                }
                return bytes == null ? Optional.empty() : Optional.of(ClassFile.of().parse(bytes));
            });
        }
    }

    /** A type as the specs write it, e.g. {@code byte[]} or {@code java.lang.String}. */
    private static String typeName(ClassDesc d) {
        if (d.isArray()) {
            return typeName(d.componentType()) + "[]";
        }
        if (d.isPrimitive()) {
            return d.displayName();
        }
        final String desc = d.descriptorString();
        return desc.substring(1, desc.length() - 1).replace('/', '.');
    }
}
