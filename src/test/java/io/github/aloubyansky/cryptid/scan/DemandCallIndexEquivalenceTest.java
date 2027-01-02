package io.github.aloubyansky.cryptid.scan;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Predicate;
import java.util.function.Supplier;

import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.crypto.engines.AESEngine;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.CryptoAsset;
import io.github.aloubyansky.cryptid.InputArtifact;
import io.github.aloubyansky.cryptid.Limits;
import io.github.aloubyansky.cryptid.bytecode.AVal;
import io.github.aloubyansky.cryptid.bytecode.Asked;
import io.github.aloubyansky.cryptid.bytecode.Call;
import io.github.aloubyansky.cryptid.bytecode.CallIndex;
import io.github.aloubyansky.cryptid.bytecode.CallResolver;
import io.github.aloubyansky.cryptid.bytecode.CallSite;
import io.github.aloubyansky.cryptid.bytecode.DemandCallIndex;
import io.github.aloubyansky.cryptid.bytecode.Flow;
import io.github.aloubyansky.cryptid.bytecode.Gaps;
import io.github.aloubyansky.cryptid.bytecode.Hit;
import io.github.aloubyansky.cryptid.bytecode.LimitMeter;
import io.github.aloubyansky.cryptid.bytecode.MethodResult;
import io.github.aloubyansky.cryptid.bytecode.ObjectSetup;
import io.github.aloubyansky.cryptid.bytecode.Selected;
import io.github.aloubyansky.cryptid.bytecode.Site;
import io.github.aloubyansky.cryptid.bytecode.Target;
import io.github.aloubyansky.cryptid.detection.CryptoDetector;
import io.github.aloubyansky.cryptid.jca.RegistryTables;
import io.github.aloubyansky.cryptid.program.CalledMethod;
import io.github.aloubyansky.cryptid.program.Hierarchy;
import io.github.aloubyansky.cryptid.program.JarCache;
import io.github.aloubyansky.cryptid.program.Program;
import io.github.aloubyansky.cryptid.program.Programs;
import io.github.aloubyansky.cryptid.program.Types;
import io.github.aloubyansky.cryptid.spec.CryptoApiMatcher;
import io.github.aloubyansky.cryptid.util.Parallel;

/**
 * The call sites {@link DemandCallIndex} finds through the call graph, interpreting callers on
 * demand, answer every question detection asks as {@link CallIndex} does, and scans give the same
 * assets with either: the second step of detection-driven analysis (docs/foundation.md).
 */
class DemandCallIndexEquivalenceTest {

    @Test
    void bouncyCastle() throws Exception {
        final Map<ArtifactCoordinates, Path> jars = new LinkedHashMap<>();
        jars.put(ArtifactCoordinates.jar("org.bouncycastle", "bcprov-jdk18on", "1"), jarOf(AESEngine.class));
        jars.put(ArtifactCoordinates.jar("org.bouncycastle", "bcpkix-jdk18on", "1"), jarOf(X509CertificateHolder.class));
        jars.put(ArtifactCoordinates.jar("org.bouncycastle", "bcutil-jdk18on", "1"), jarOf(ContentInfo.class));
        final Result r = compare(jars);
        assertTrue(r.questions > 0, "no questions asked");
        assertEquals(List.of(), r.mismatches);
    }

    /** All JARs listed in the file named by {@code -Dclosure.jars}, e.g. Keycloak's. */
    @Test
    @Tag("e2e")
    void listedJars() throws Exception {
        final String list = System.getProperty("closure.jars");
        assumeTrue(list != null, "-Dclosure.jars not set");
        final Map<ArtifactCoordinates, Path> jars = new LinkedHashMap<>();
        for (String line : Files.readAllLines(Path.of(list))) {
            jars.put(ArtifactCoordinates.jar("listed", "a" + jars.size(), "1"), Path.of(line));
        }
        final Result r = compare(jars);
        System.out.printf("demand call index: %d questions, %d hits, %d methods interpreted, %d mismatches%n",
                r.questions, r.hits, r.interpreted, r.mismatches.size());
        assertEquals(List.of(), r.mismatches.subList(0, Math.min(20, r.mismatches.size())));
    }

    private record Result(int questions, long hits, long interpreted, List<String> mismatches) {
    }

    /** Records the questions detection asks, with the scanned artifact's methods interpreted by another resolver. */
    private record Recording(CallResolver delegate, CallResolver interpreter, Set<String> questions) implements CallResolver {
        @Override
        public List<Hit> resolve(String method, long params, String on, Gaps gaps) {
            questions.add(method + "#" + params + (on == null ? "" : "#" + on));
            return delegate.resolve(method, params, on, gaps);
        }

        @Override
        public List<Hit> resolveOnReceiver(String method, AVal.StoredParam stored, Gaps gaps) {
            return delegate.resolveOnReceiver(method, stored, gaps);
        }

        @Override
        public Selected select(String method, long selectors, Set<Object> consts, boolean open, CallSite call, int arg) {
            return delegate.select(method, selectors, consts, open, call, arg);
        }

        @Override
        public List<Hit> resolveSelected(String method, long params, long selectors, CallSite call, int arg, Gaps gaps) {
            return delegate.resolveSelected(method, params, selectors, call, arg, gaps);
        }

        @Override
        public Set<AVal.StoredParam> storedSelected(String method, long selectors, CallSite call, int arg) {
            return delegate.storedSelected(method, selectors, call, arg);
        }

        @Override
        public Selected selectRows(String method, long selectors, CallSite call, int arg) {
            return delegate.selectRows(method, selectors, call, arg);
        }

        @Override
        public List<Call> callsReaching(String method) {
            return delegate.callsReaching(method);
        }

        @Override
        public List<Target> targets(Call call) {
            return interpreter.targets(call);
        }

        @Override
        public List<Target> targetsGiven(Call call) {
            return interpreter.targetsGiven(call);
        }

        @Override
        public ObjectSetup givenTo(AVal.StoredParam stored, int object) {
            return interpreter.givenTo(stored, object);
        }

        @Override
        public Hierarchy.View view(String artifact) {
            return delegate.view(artifact);
        }

        @Override
        public <K> Map<K, Set<String>> methodsCalling(String artifact, Map<K, Predicate<CalledMethod>> tests) {
            return interpreter.methodsCalling(artifact, tests);
        }

        @Override
        public Call callAt(int site) {
            return interpreter.callAt(site);
        }

        @Override
        public List<AVal.Ref> rows(AVal.PendingKey key) {
            return interpreter.rows(key);
        }

        @Override
        public MethodResult method(String artifact, String method) {
            return interpreter.method(artifact, method);
        }

        @Override
        public MethodResult.Closure closure(String artifact, Set<String> methods) {
            return interpreter.closure(artifact, methods);
        }

        @Override
        public <T> Optional<T> ask(Supplier<T> question) {
            return interpreter.ask(question);
        }

        @Override
        public boolean open() {
            return interpreter.open();
        }
    }

    private static ArtifactScan scan(DemandCallIndex callers, BytecodeScanner scanner, Program program,
            ArtifactCoordinates artifact) {
        return Scans.finish(callers, new Parallel(1), List.of(scanner.start(program.artifact(artifact.path())))).get(0);
    }

    private static Path jarOf(Class<?> c) throws Exception {
        return Path.of(c.getProtectionDomain().getCodeSource().getLocation().toURI());
    }

    private static Result compare(Map<ArtifactCoordinates, Path> jars) throws Exception {
        final List<String> mismatches = new ArrayList<>();
        try (JarCache cache = new JarCache()) {
            final Set<String> classes = new HashSet<>();
            final Map<ArtifactCoordinates, Path> readable = new LinkedHashMap<>();
            jars.forEach((c, jar) -> {
                try {
                    classes.addAll(cache.classNames(jar));
                    readable.put(c, jar);
                } catch (RuntimeException e) {
                    // unreadable: not analyzed
                }
            });
            final Program program = Programs.read(cache, readable.entrySet().stream()
                    .map(e -> InputArtifact.builder(e.getKey(), e.getValue()).build()).toList());
            final Hierarchy hierarchy = program.classes();
            final DemandCallIndex demand = new DemandCallIndex(program, BytecodeScanner.orderOf(Scans.SPECS, program),
                    (a, m) -> true, new LimitMeter(Limits.defaults()));
            // the reference: every method of every JAR interpreted, its calls indexed, by an index of
            // its own, so that what the other one interprets is only what it's asked for
            final DemandCallIndex whole = new DemandCallIndex(program, BytecodeScanner.orderOf(Scans.SPECS, program),
                    (a, m) -> true, new LimitMeter(Limits.defaults()));
            final CallIndex index = new CallIndex(classes, hierarchy);
            final CryptoApiMatcher matcher = Scans.SPECS.cryptoApis();
            final RegistryTables names = Scans.names(program);
            final BytecodeScanner withDemandIndex = new BytecodeScanner(Scans.SPECS, program, demand, names::of);
            for (Map.Entry<ArtifactCoordinates, Path> e : readable.entrySet()) {
                final ArtifactCoordinates c = e.getKey();
                final List<MethodResult> all = index.addAll(whole, program.models(e.getValue()), c);
                // the candidates prepare finds, interpreting only closures, are those of the whole JAR
                final CryptoDetector screen = new CryptoDetector(matcher, types(hierarchy, c), null, Flow.of(null));
                final List<String> expected = all.stream().filter(screen::mayDetect).map(MethodResult::method)
                        .toList();
                final BytecodeScanner.CandidateMethods prepared = Asked.of(demand,
                        () -> withDemandIndex.candidates(program.artifact(c.path()),
                                withDemandIndex.calling(program.artifact(c.path()))));
                if (!expected.equals(prepared.methods().stream().map(MethodResult::method).toList())) {
                    mismatches.add("candidates of " + c);
                }
            }
            index.finish();

            final Set<String> questions = ConcurrentHashMap.newKeySet();
            final BytecodeScanner withWholeIndex = new BytecodeScanner(Scans.SPECS, program,
                    new Recording(index, whole, questions), names::of);
            long hits = 0;
            for (Map.Entry<ArtifactCoordinates, Path> e : readable.entrySet()) {
                final ArtifactCoordinates c = e.getKey();
                final ArtifactScan withIndex = scan(whole, withWholeIndex, program, c);
                final ArtifactScan withDemand = scan(demand, withDemandIndex, program, c);
                final String a = describe(withIndex.assets());
                final String b = describe(withDemand.assets());
                if (!a.equals(b)) {
                    mismatches.add("assets of " + c);
                    if (System.getProperty("dump.dir") != null) {
                        Files.writeString(Path.of(System.getProperty("dump.dir"), "index.txt"), a);
                        Files.writeString(Path.of(System.getProperty("dump.dir"), "demand.txt"), b);
                        Files.writeString(Path.of(System.getProperty("dump.dir"), "index2.txt"),
                                describe(scan(whole, withWholeIndex, program, c).assets()));
                    }
                }
            }
            for (String q : questions) {
                final String[] asked = q.split("#");
                final String method = asked[0];
                final long params = Long.parseLong(asked[1]);
                final String on = asked.length > 2 ? asked[2] : null;
                final List<Hit> expected = index.resolve(method, params, on, null);
                hits += expected.size();
                final String a = describeHits(expected);
                final String b = describeHits(Asked.of(demand, () -> demand.resolve(method, params, on, null)));
                if (!a.equals(b)) {
                    mismatches.add(q + "\n  expected " + a + "\n  actual   " + b);
                }
            }
            return new Result(questions.size(), hits, demand.methodsInterpreted(), mismatches);
        }
    }

    private static Types types(Hierarchy hierarchy, ArtifactCoordinates c) {
        return Types.of(hierarchy.view(List.of(c.path())));
    }

    private static String describeHits(List<Hit> hits) {
        final StringBuilder sb = new StringBuilder();
        for (Hit h : hits) {
            final Site s = h.site();
            sb.append(h.value()).append(" @ ").append(s.file()).append(':').append(s.line()).append(' ')
                    .append(s.callerMethod())
                    .append(' ').append(s.signature()).append(' ').append(s.artifact()).append(' ')
                    .append(Arrays.toString(s.args())).append("; ");
        }
        return sb.toString();
    }

    private static String describe(List<CryptoAsset> assets) {
        final StringBuilder sb = new StringBuilder();
        for (CryptoAsset a : assets) {
            sb.append(a).append(' ').append(a.occurrences()).append(' ')
                    .append(a.dependsOn().stream().map(CryptoAsset::name).toList()).append('\n');
        }
        return sb.toString();
    }
}
