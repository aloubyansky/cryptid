package io.github.aloubyansky.cryptid.research;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import io.github.aloubyansky.cryptid.bytecode.CallSite;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs;

/**
 * Research, roadmap step 3b, approach 7: the JCA as the floor. Bouncy Castle's provider
 * registrations, read from bytecode ({@link BcRegistrationsTest}), name an SPI class per JCA
 * service; the SPI class's construction builds lightweight objects, e.g. {@code AES$ECB} builds an
 * {@code AESEngine}. This measures how many of the Bouncy Castle classes the specs construct are
 * built that way, so that the registration names them without a spec.
 *
 * <p>
 * From each registered class, its methods, those of its superclasses in the JAR, and those of
 * their nested and anonymous classes are followed, through static calls, constructors and
 * constructor references, not through virtual calls. Every class constructed or called statically on the way
 * counts as built by that service.
 *
 * <p>
 * Off by default. Run with {@code mvn test -Dtest=BcSpiBridgeTest -Dresearch.bc}, and {@code
 * -Dresearch.bc.releases=1.85,1.87} (default: 1.87). Writes {@code target/research/bc-spi-bridge.md}.
 */
@Tag("research")
class BcSpiBridgeTest {

    /** Packages of Bouncy Castle's lightweight API, for counting what the specs don't name. */
    private static final List<String> LIGHTWEIGHT = List.of("org/bouncycastle/crypto/", "org/bouncycastle/pqc/crypto/");
    private static final List<String> NOT_PRIMITIVES = List.of("/params/", "/util/", "/io/", "/digests/EncodableDigest",
            "/CryptoServicePurpose", "/CryptoServiceProperties", "Exception");

    @Test
    void registrationsBuildLightweightClasses() throws Exception {
        final String property = System.getProperty("research.bc");
        assumeTrue(property != null, "-Dresearch.bc not set");
        final Path repo = property.isBlank() || property.equals("true")
                ? Path.of(System.getProperty("user.home"), ".m2", "repository")
                : Path.of(property);
        final String only = System.getProperty("research.bc.releases", "1.87");
        final Set<String> chosen = Set.of(only.split(","));

        // classes the specs construct: owners of Bouncy Castle <init> entries
        final Set<String> specClasses = CryptoApiSpecs.load().apis().stream()
                .map(CryptoApiSpecs.ApiSpec::api)
                .filter(a -> a.startsWith("org.bouncycastle.") && a.contains("#<init>("))
                .map(a -> a.substring(0, a.indexOf('#')).replace('.', '/'))
                .collect(Collectors.toCollection(TreeSet::new));

        final StringBuilder report = new StringBuilder("# Lightweight classes built by registered JCA services\n\n");
        report.append(specClasses.size()).append(" Bouncy Castle classes are constructed by spec entries.\n\n");
        report.append(
                "| Release | Services | Spec classes in bcprov | Built by a service | Not built | Other lightweight classes built |\n")
                .append("| --- | ---: | ---: | ---: | ---: | ---: |\n");
        final StringBuilder details = new StringBuilder();
        for (BcSpecDriftTest.Release r : BcSpecDriftTest.releases(repo.resolve("org/bouncycastle"))) {
            if (!chosen.contains(r.version())) {
                continue;
            }
            final BcRegistrationsTest.Extraction e = BcRegistrationsTest.extract(r.jars().get(0));
            final Bridge bridge = new Bridge(e.program);
            // built class -> the services building it
            final Map<String, Set<String>> builtBy = new TreeMap<>();
            for (Map.Entry<String, Set<String>> s : e.services.entrySet()) {
                for (String cls : s.getValue()) {
                    for (String built : bridge.built(cls.replace('.', '/'))) {
                        builtBy.computeIfAbsent(built, k -> new TreeSet<>()).add(s.getKey());
                    }
                }
            }
            final Set<String> inJar = specClasses.stream().filter(e.program.classes::containsKey)
                    .collect(Collectors.toCollection(TreeSet::new));
            final Set<String> found = inJar.stream().filter(builtBy::containsKey)
                    .collect(Collectors.toCollection(TreeSet::new));
            final Set<String> missed = new TreeSet<>(inJar);
            missed.removeAll(found);
            final Set<String> others = builtBy.keySet().stream()
                    .filter(c -> LIGHTWEIGHT.stream().anyMatch(c::startsWith))
                    .filter(c -> NOT_PRIMITIVES.stream().noneMatch(c::contains))
                    .filter(c -> !specClasses.contains(c))
                    .collect(Collectors.toCollection(TreeSet::new));
            report.append(String.format(Locale.ROOT, "| %s | %d | %d | %d | %d | %d |%n", r.version(), e.services.size(),
                    inJar.size(), found.size(), missed.size(), others.size()));

            details.append("\n## ").append(r.version()).append("\n\n### Spec classes built, with up to 3 services each\n\n");
            for (String c : found) {
                details.append("- `").append(c.replace('/', '.')).append("`: ")
                        .append(builtBy.get(c).stream().limit(3).collect(Collectors.joining(", ")))
                        .append(builtBy.get(c).size() > 3 ? ", ... (" + builtBy.get(c).size() + ")" : "").append('\n');
            }
            details.append("\n### Spec classes no service builds\n\n");
            missed.forEach(c -> details.append("- `").append(c.replace('/', '.')).append("`\n"));
            details.append("\n### Lightweight classes built that no spec constructs\n\n");
            others.forEach(c -> details.append("- `").append(c.replace('/', '.')).append("`: ")
                    .append(builtBy.get(c).stream().limit(2).collect(Collectors.joining(", "))).append('\n'));
        }
        final String text = report.append(details).toString();
        final Path out = Path.of("target", "research", "bc-spi-bridge.md");
        Files.createDirectories(out.getParent());
        Files.writeString(out, text);
        System.out.println(text.substring(0, text.indexOf("\n## ")));
        System.out.println("Written to " + out.toAbsolutePath());
    }

    /** What a registered class builds, over the JAR's call sites. */
    private static final class Bridge {

        private final BcRegistrationsTest.Program program;
        /** calling method -> its call sites */
        private final Map<String, List<CallSite>> byMethod = new HashMap<>();
        /** class -> its methods with call sites */
        private final Map<String, Set<String>> methodsOf = new HashMap<>();
        private final Map<String, Set<String>> cache = new HashMap<>();

        Bridge(BcRegistrationsTest.Program program) {
            this.program = program;
            for (CallSite cs : program.calls) {
                byMethod.computeIfAbsent(cs.method(), k -> new ArrayList<>()).add(cs);
                final String owner = cs.method().substring(0, cs.method().indexOf('.'));
                methodsOf.computeIfAbsent(owner, k -> new TreeSet<>()).add(cs.method());
            }
        }

        Set<String> built(String cls) {
            return cache.computeIfAbsent(cls, this::compute);
        }

        private Set<String> compute(String cls) {
            final Set<String> result = new TreeSet<>();
            final Set<String> seenClasses = new HashSet<>();
            final Set<String> seenMethods = new HashSet<>();
            final Deque<String> methods = new ArrayDeque<>();
            // the class, and the superclasses in the JAR whose methods it inherits, e.g. engineInitSign
            for (String c = cls; c != null && program.classes.containsKey(c); c = program.classes.get(c).superclass()) {
                addClass(c, seenClasses, seenMethods, methods);
            }
            while (!methods.isEmpty()) {
                for (CallSite cs : byMethod.getOrDefault(methods.pop(), List.of())) {
                    final String owner = cs.owner();
                    if (!program.classes.containsKey(owner)) {
                        continue;
                    }
                    final boolean constructor = cs.name().equals("<init>");
                    if (constructor || cs.isStatic()) {
                        if (!owner.equals(cls) && !program.isSubtype(cls, owner)) {
                            result.add(owner);
                        }
                        final String target = owner + "." + cs.name() + cs.descriptor();
                        if (seenMethods.add(target)) {
                            methods.add(target);
                        }
                        // a nested or anonymous class created here, e.g. a provider of engines
                        if (constructor && owner.contains("$")) {
                            addClass(owner, seenClasses, seenMethods, methods);
                        }
                    }
                }
            }
            return result;
        }

        private void addClass(String cls, Set<String> seenClasses, Set<String> seenMethods, Deque<String> methods) {
            if (!seenClasses.add(cls)) {
                return;
            }
            for (Map.Entry<String, Set<String>> m : methodsOf.entrySet()) {
                if (m.getKey().equals(cls) || m.getKey().startsWith(cls + "$")) {
                    for (String method : m.getValue()) {
                        if (seenMethods.add(method)) {
                            methods.add(method);
                        }
                    }
                }
            }
        }
    }
}
