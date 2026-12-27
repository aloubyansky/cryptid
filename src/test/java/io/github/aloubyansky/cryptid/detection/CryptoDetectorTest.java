package io.github.aloubyansky.cryptid.detection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import javax.tools.ToolProvider;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.ibm.mapper.model.INode;

import io.github.aloubyansky.cryptid.bytecode.AVal;
import io.github.aloubyansky.cryptid.bytecode.Analyzer;
import io.github.aloubyansky.cryptid.bytecode.Flow;
import io.github.aloubyansky.cryptid.model.CryptoAssetModeler;
import io.github.aloubyansky.cryptid.program.Types;
import io.github.aloubyansky.cryptid.spec.CryptoApiMatcher;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs;

/** Checks how findings are built from the object graph. */
class CryptoDetectorTest {

    private static final String ONE_OF_SEVERAL = """
            package org.acme;

            import java.security.Signature;
            import java.security.spec.MGF1ParameterSpec;
            import java.security.spec.PSSParameterSpec;

            public class Pss {
                public static Signature create(int bits) throws Exception {
                    Signature signature = Signature.getInstance("RSASSA-PSS");
                    PSSParameterSpec spec;
                    switch (bits) {
                        case 256:
                            spec = new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1);
                            break;
                        case 384:
                            spec = new PSSParameterSpec("SHA-384", "MGF1", MGF1ParameterSpec.SHA384, 48, 1);
                            break;
                        default:
                            spec = new PSSParameterSpec("SHA-512", "MGF1", MGF1ParameterSpec.SHA512, 64, 1);
                    }
                    signature.setParameter(spec);
                    return signature;
                }
            }
            """;

    @TempDir
    Path tmp;

    /** An argument that is one of several objects gives one finding per object, as for values. */
    /**
     * A cause lost in another artifact is said where the occurrence's artifact calls or reads it,
     * then where it was lost: every place, in the artifacts that lost it, through any artifacts in
     * between, in the order causes have.
     */
    @Test
    void causesLostInAnotherArtifactSayWhereTheyAreReachedAndLost() {
        final AVal.Unknown lost = AVal.Unknown.of(AVal.Cause.CALL, "lib/It.drainTo", "lib/It.drainToString()Ljava/lang/String;",
                253);
        final AVal.Unknown nul = AVal.Unknown.of(AVal.Cause.COMPUTED, "null literal", "lib/It.of()Llib/It;", 9);
        final AVal.Unknown between = AVal.Unknown.of(AVal.Cause.CALL, "lib/It.drainToString", "mid/M.m()Ljava/lang/String;", 7,
                Set.of(lost));
        final AVal.Unknown field = AVal.Unknown.of(AVal.Cause.FIELD, "mid/M.f", "mid/M.m()Ljava/lang/String;", 8);
        final AVal.Unknown here = AVal.Unknown.of(AVal.Cause.CALL, "mid/M.m", "app/A.a()V", 176, Set.of(between, field, nul));
        assertEquals("call mid/M.m app/A.a()V:176 via call lib/It.drainTo lib/It.drainToString()Ljava/lang/String;:253"
                + "; field mid/M.f mid/M.m()Ljava/lang/String;:8; computed null literal lib/It.of()Llib/It;:9",
                CryptoDetector.render(here));
        assertEquals("call lib/It.drainTo lib/It.drainToString()Ljava/lang/String;:253", CryptoDetector.render(lost));
    }

    @Test
    void oneFindingPerPossibleObject() throws Exception {
        final List<Analyzer.MethodResult> methods = analyze("org/acme/Pss.java", ONE_OF_SEVERAL);
        final CryptoDetector detector = new CryptoDetector(new CryptoApiMatcher(CryptoApiSpecs.load()),
                new Types(getClass().getClassLoader()), null, Flow.of(null));
        final List<Finding> findings = detector.detect(methods).stream()
                .filter(f -> f.call().owner().equals("java/security/Signature")).toList();
        assertEquals(3, findings.size(), findings.toString());

        final CryptoAssetModeler modeler = new CryptoAssetModeler();
        final Set<String> digests = new TreeSet<>();
        for (Finding f : findings) {
            final List<String> names = new ArrayList<>();
            for (INode n : modeler.toNodes(f.detection())) {
                collect(n, names);
            }
            final List<String> sha = names.stream().filter(s -> s.startsWith("SHA")).distinct().toList();
            assertEquals(1, sha.size(), "one digest per finding: " + names);
            digests.addAll(sha);
        }
        assertEquals(Set.of("SHA-256", "SHA-384", "SHA-512"), digests);
    }

    private static final String TWO_INITS = """
            package org.acme;

            import java.security.Key;
            import javax.crypto.Cipher;

            public class Twice {
                public static void use(Key a, Key b) throws Exception {
                    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                    cipher.init(Cipher.ENCRYPT_MODE, a);
                    cipher.init(Cipher.DECRYPT_MODE, b);
                }
            }
            """;

    /** Two calls of one API on an object are two events, each with its own place and values. */
    @Test
    void oneEventPerCall() throws Exception {
        final CryptoDetector detector = new CryptoDetector(new CryptoApiMatcher(CryptoApiSpecs.load()),
                new Types(getClass().getClassLoader()), null, Flow.of(null));
        final List<Finding> findings = detector.detect(analyze("org/acme/Twice.java", TWO_INITS));
        assertEquals(1, findings.size(), findings.toString());
        final List<Detection> next = findings.get(0).detection().children().get(-1);
        assertEquals(1, next.size(), "one node for the calls of an API");
        final List<String> events = new ArrayList<>();
        for (CryptoEvent e : next.get(0).events()) {
            events.add(e.at().line() + ": " + e.values().get(0).stream().map(CryptoEvent.Value::constant).toList());
        }
        assertEquals(List.of("9: [1]", "10: [2]"), events);
        assertEquals(2, next.get(0).values().get(0).size(), "the node holds both calls' values");
    }

    private static final String ALTERNATIVES = """
            package org.acme;

            import java.security.Signature;
            import java.security.spec.MGF1ParameterSpec;
            import java.security.spec.PSSParameterSpec;

            public class Alternatives {
                public static Signature create(int bits) throws Exception {
                    Signature signature = Signature.getInstance("RSASSA-PSS");
                    if (bits == 256) {
                        signature.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
                    } else if (bits == 384) {
                        signature.setParameter(new PSSParameterSpec("SHA-384", "MGF1", MGF1ParameterSpec.SHA384, 48, 1));
                    } else {
                        signature.setParameter(new PSSParameterSpec("SHA-512", "MGF1", MGF1ParameterSpec.SHA512, 64, 1));
                    }
                    return signature;
                }

                public static Signature twice() throws Exception {
                    Signature signature = Signature.getInstance("RSASSA-PSS");
                    signature.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
                    signature.setParameter(new PSSParameterSpec("SHA-384", "MGF1", MGF1ParameterSpec.SHA384, 48, 1));
                    return signature;
                }
            }
            """;

    /**
     * Calls of one API on an object in exclusive branches are alternatives, as webauthn4j's
     * {@code SignatureUtil} sets a different PSS spec in each branch of an {@code if} chain: one
     * finding each. Calls in sequence stay one event.
     */
    @Test
    void oneFindingPerAlternativeCall() throws Exception {
        final List<Analyzer.MethodResult> methods = analyze("org/acme/Alternatives.java", ALTERNATIVES);
        final CryptoDetector detector = new CryptoDetector(new CryptoApiMatcher(CryptoApiSpecs.load()),
                new Types(getClass().getClassLoader()), null, Flow.of(null));
        final List<Finding> findings = detector.detect(methods).stream()
                .filter(f -> f.call().owner().equals("java/security/Signature")).toList();
        final List<Finding> create = findings.stream().filter(f -> f.call().method().contains(".create(")).toList();
        assertEquals(3, create.size(), create.toString());
        final CryptoAssetModeler modeler = new CryptoAssetModeler();
        final Set<String> digests = new TreeSet<>();
        for (Finding f : create) {
            final List<String> names = new ArrayList<>();
            for (INode n : modeler.toNodes(f.detection())) {
                collect(n, names);
            }
            final List<String> sha = names.stream().filter(x -> x.startsWith("SHA")).distinct().toList();
            assertEquals(1, sha.size(), "one digest per finding: " + names);
            digests.addAll(sha);
        }
        assertEquals(Set.of("SHA-256", "SHA-384", "SHA-512"), digests);
        assertEquals(1, findings.stream().filter(f -> f.call().method().contains(".twice(")).count());
    }

    private static void collect(INode node, List<String> names) {
        names.add(node.asString());
        node.getChildren().values().forEach(c -> collect(c, names));
    }

    private List<Analyzer.MethodResult> analyze(String path, String source) throws Exception {
        final Path src = tmp.resolve("src").resolve(path);
        Files.createDirectories(src.getParent());
        Files.writeString(src, source);
        final Path classes = tmp.resolve("classes");
        Files.createDirectories(classes);
        assertEquals(0,
                ToolProvider.getSystemJavaCompiler().run(null, null, null, "-g", "-d", classes.toString(), src.toString()));
        final Analyzer analyzer = new Analyzer();
        analyzer.addClasses(classes);
        // as the scanner has it: the order of calls of specified APIs, for alternatives
        final CryptoApiMatcher matcher = new CryptoApiMatcher(CryptoApiSpecs.load());
        final Types types = new Types(getClass().getClassLoader());
        analyzer.recordOrderOf(cs -> !matcher.match(cs, types).isEmpty());
        final List<Analyzer.MethodResult> methods = analyzer.analyze();
        assertTrue(!methods.isEmpty());
        return methods;
    }
}
