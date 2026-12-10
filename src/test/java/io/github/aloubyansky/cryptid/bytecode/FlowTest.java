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
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-g", "-d", classes.toString(), src.toString()));
        final Analyzer analyzer = new Analyzer();
        analyzer.addClasses(classes);
        final Map<String, ClassInfo> infos = analyzer.classInfos();
        final CallIndex index = new CallIndex(infos.keySet());
        index.addClasses(infos);
        final List<Analyzer.MethodResult> methods = analyzer.analyze();
        index.addCalls(methods, "");
        index.finish();
        final Flow flow = Flow.of(index);

        final Flow.Values passed = flow.values(getInstance(methods, "digest"), 0);
        assertEquals(Set.of(), passed.local());
        assertEquals(List.of("SHA-256"), passed.fromCallers().stream().map(Callers.Hit::value).toList());
        assertEquals(List.of(Flow.Kind.CALLER_UNKNOWN), passed.gaps().stream().map(Flow.Gap::kind).toList());
        final Flow.Gap runtime = passed.gaps().get(0);
        assertEquals("org/acme/Digests.runtime()V", runtime.method());
        assertEquals(15, runtime.at().line());

        final Flow.Values unused = flow.values(getInstance(methods, "unused"), 0);
        assertEquals(List.of(new Flow.Gap(Flow.Kind.NO_CALLERS, "org/acme/Digests.unused(Ljava/lang/String;)Ljava/security/MessageDigest;", null)),
                unused.gaps());

        final Flow.Values unknown = flow.values(getInstance(methods, "unknown"), 0);
        assertEquals(List.of(new Flow.Gap(Flow.Kind.UNKNOWN, "org/acme/Digests.unknown()Ljava/security/MessageDigest;", null)),
                unknown.gaps());
    }

    private static CallSite getInstance(List<Analyzer.MethodResult> methods, String method) {
        return methods.stream().filter(m -> m.method().contains("." + method + "(")).findFirst().orElseThrow().calls().stream()
                .filter(c -> c.name().equals("getInstance")).findFirst().orElseThrow();
    }
}
