package io.github.aloubyansky.cryptid.bytecode;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;

import javax.tools.ToolProvider;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.aloubyansky.cryptid.program.ClassInfo;

/** Checks where an answer's values and gaps are located. */
class FlowTest {

    private static final String SOURCE = """
            package org.acme;

            import java.security.MessageDigest;

            public class Digests {
                static MessageDigest digest(String alg) throws Exception {
                    return MessageDigest.getInstance(alg);
                }

                void constant() throws Exception {
                    digest("SHA-256");
                }

                void runtime() throws Exception {
                    digest(System.getProperty("alg"));
                }

                static MessageDigest unused(String alg) throws Exception {
                    return MessageDigest.getInstance(alg);
                }

                MessageDigest unknown() throws Exception {
                    return MessageDigest.getInstance(System.getProperty("alg"));
                }
            }
            """;

    @TempDir
    Path tmp;

    /**
     * A value passed in is located at each caller passing it, a caller passing a runtime value is a
     * gap there; a method nothing calls is a gap at the call, as is a value nothing is known about.
     */
    @Test
    void gapsAreLocated() throws Exception {
        final Path src = tmp.resolve("src/org/acme/Digests.java");
        Files.createDirectories(src.getParent());
        Files.writeString(src, SOURCE);
        final Path classes = Files.createDirectories(tmp.resolve("classes"));
        assertEquals(0,
                ToolProvider.getSystemJavaCompiler().run(null, null, null, "-g", "-d", classes.toString(), src.toString()));
        final Analyzer analyzer = new Analyzer();
        analyzer.addClasses(classes);
        final Map<String, ClassInfo> infos = analyzer.classInfos();
        final CallIndex index = new CallIndex(infos.keySet());
        index.addClasses(infos);
        final List<Analyzer.MethodResult> methods = index.addOnly(analyzer);
        final Flow flow = Flow.of(index);

        final Flow.Values passed = flow.values(getInstance(methods, "digest"), 0);
        assertEquals(Set.of(), passed.local());
        assertEquals(List.of("SHA-256"), passed.fromCallers().stream().map(Callers.Hit::value).toList());
        assertEquals(List.of(Flow.Kind.UNKNOWN), passed.gaps().stream().map(Flow.Gap::kind).toList());
        final Flow.Gap runtime = passed.gaps().get(0);
        assertEquals("org/acme/Digests.runtime()V", runtime.method());
        assertEquals(15, runtime.at().line());
        // why, from the caller's argument: chosen by a call the analysis doesn't follow, there
        assertEquals(List.of("call java/lang/System.getProperty org/acme/Digests.runtime()V"), causes(runtime));

        final String unusedMethod = "org/acme/Digests.unused(Ljava/lang/String;)Ljava/security/MessageDigest;";
        final Flow.Values unused = flow.values(getInstance(methods, "unused"), 0);
        assertEquals(List.of(new Flow.Gap(Flow.Kind.UNKNOWN, unusedMethod, null, null,
                Set.of(AVal.Unknown.of(AVal.Cause.NO_CALLERS, unusedMethod, unusedMethod, -1)))), unused.gaps());

        final Flow.Values unknown = flow.values(getInstance(methods, "unknown"), 0);
        assertEquals(1, unknown.gaps().size());
        assertEquals(Flow.Kind.UNKNOWN, unknown.gaps().get(0).kind());
        assertEquals(List.of("call java/lang/System.getProperty org/acme/Digests.unknown()Ljava/security/MessageDigest;"),
                causes(unknown.gaps().get(0)));
    }

    private static List<String> causes(Flow.Gap g) {
        return g.causes().stream().map(u -> u.kind().label() + " " + u.detail() + " " + u.method()).toList();
    }

    private static final String SELECTED = """
            package org.acme;

            import java.security.Signature;

            public class Signatures {
                static Signature sign(String jws) throws Exception {
                    return Signature.getInstance("RS256".equals(jws) ? "SHA256withRSA" : "SHA384withRSA");
                }

                static Signature forward(String jws) throws Exception {
                    return sign(jws);
                }

                void direct() throws Exception {
                    sign("RS256");
                }

                void indirect() throws Exception {
                    forward("RS384");
                }

                static Signature unused(boolean pss) throws Exception {
                    return Signature.getInstance(pss ? "RSASSA-PSS" : "SHA256withRSA");
                }
            }
            """;

    /**
     * Constants a parameter selects are reported at the callers choosing it, through callers
     * passing it on; for a method nothing calls, at the call.
     */
    @Test
    void selectedConstantsAreChosenByCallers() throws Exception {
        final List<Analyzer.MethodResult> methods = analyze("org/acme/Signatures.java", SELECTED);
        final Flow flow = flow(methods);

        final Flow.Values sign = flow.values(getInstance(methods, "sign"), 0);
        assertEquals(Set.of(), sign.local());
        assertEquals(
                List.of("direct:SHA256withRSA", "direct:SHA384withRSA", "indirect:SHA256withRSA", "indirect:SHA384withRSA"),
                sign.fromCallers().stream()
                        .map(h -> h.site().callerMethod().replaceAll(".*\\.(\\w+)\\(.*", "$1") + ":" + h.value())
                        .sorted().toList());

        final Flow.Values unused = flow.values(getInstance(methods, "unused"), 0);
        assertEquals(Set.of("RSASSA-PSS", "SHA256withRSA"), unused.local());
        assertEquals(List.of(), unused.fromCallers());
    }

    private List<Analyzer.MethodResult> analyze(String path, String source) throws Exception {
        final Path src = tmp.resolve("src-sel").resolve(path);
        Files.createDirectories(src.getParent());
        Files.writeString(src, source);
        final Path classes = Files.createDirectories(tmp.resolve("classes-sel"));
        assertEquals(0,
                ToolProvider.getSystemJavaCompiler().run(null, null, null, "-g", "-d", classes.toString(), src.toString()));
        final Analyzer analyzer = new Analyzer();
        analyzer.addClasses(classes);
        methodsAnalyzer = analyzer;
        analyzer.keepLatest();
        return analyzer.analyze();
    }

    private Analyzer methodsAnalyzer;

    private Flow flow(List<Analyzer.MethodResult> methods) {
        final Map<String, ClassInfo> infos = methodsAnalyzer.classInfos();
        final CallIndex index = new CallIndex(infos.keySet());
        index.addClasses(infos);
        index.addStores(methodsAnalyzer);
        index.addCalls(methods, "");
        index.finish();
        return Flow.of(index);
    }

    private static CallSite getInstance(List<Analyzer.MethodResult> methods, String method) {
        return methods.stream().filter(m -> m.method().contains("." + method + "(")).findFirst().orElseThrow().calls().stream()
                .filter(c -> c.name().equals("getInstance")).findFirst().orElseThrow();
    }
}
