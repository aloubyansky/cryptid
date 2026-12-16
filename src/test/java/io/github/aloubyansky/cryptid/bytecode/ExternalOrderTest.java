package io.github.aloubyansky.cryptid.bytecode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import javax.tools.ToolProvider;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A method found by the receiver's class, which no closure has, calls another artifact's method:
 * its summary is asked for when read, nothing yet until it's made, so the caller's answer doesn't
 * depend on which method was asked about first (issue 1 of settling on demand).
 */
class ExternalOrderTest {

    private static final String Q = "app/App.q()Ljava/lang/String;";
    private static final String TARGET = "app/Impl.name()Ljava/lang/String;";
    private static final String ALG = "lib/Other.alg()Ljava/lang/String;";
    private static final String M = "app/Prefixed.m()Ljava/lang/String;";
    private static final String R = "app/Prefixed.r()Ljava/lang/String;";

    @TempDir
    static Path tmp;

    @BeforeAll
    static void compile() throws Exception {
        final Path lib = Files.createDirectories(tmp.resolve("lib"));
        final Path app = Files.createDirectories(tmp.resolve("app"));
        final Path other = tmp.resolve("Other.java");
        Files.writeString(other, "package lib; public class Other { public static String alg() { return \"AES\"; } }");
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-d", lib.toString(), other.toString()));
        final Path src = tmp.resolve("App.java");
        Files.writeString(src, """
                package app;
                interface Named { String name(); }
                class Impl implements Named { public String name() { return lib.Other.alg(); } }
                final class App { static String q() { Named n = new Impl(); return n.name(); } }
                final class Prefixed {
                    static String m() { return lib.Other.alg(); }
                    static String r() { return "x" + m(); }
                }
                """);
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-cp", lib.toString(), "-d", app.toString(),
                src.toString()));
    }

    /** Asks the questions in turn, the other artifact's summary made once asked for, as a site makes it. */
    private static AVal.Passed ask(List<String> questions, String of) throws Exception {
        final Analyzer analyzer = new Analyzer();
        analyzer.addClasses(tmp.resolve("app"));
        final Set<String> asked = new HashSet<>();
        final Set<String> made = new HashSet<>();
        analyzer.externalReturns(new ExternalReturns() {
            @Override
            public AVal.Passed returned(String call, long[] bits) {
                if (!call.equals(ALG)) {
                    return null;
                }
                asked.add(call);
                return made.contains(call)
                        ? new AVal.Passed(Set.of("AES"), AVal.Completeness.EXACT, 0, Set.of(), 0, Set.of())
                        : PENDING;
            }

            @Override
            public Collection<String> settle() {
                final List<String> changed = new ArrayList<>();
                for (String call : asked) {
                    if (made.add(call)) {
                        changed.add(call);
                    }
                }
                return changed;
            }
        });
        for (String q : questions) {
            analyzer.analyze(analyzer.closure(List.of(q)));
        }
        return analyzer.returnSummary(of);
    }

    @Test
    void sameAnswerEitherOrder() throws Exception {
        final AVal.Passed first = ask(List.of(Q), Q);
        assertEquals(Set.of("AES"), first.consts());
        assertEquals(AVal.Completeness.EXACT, first.completeness());
        assertEquals(first, ask(List.of(TARGET, Q), Q));
        assertEquals(ask(List.of(TARGET), TARGET), ask(List.of(Q, TARGET), TARGET));
    }

    /**
     * A method returning only what's nothing yet has no summary yet, rather than one that's no
     * value: its reader keeps no trace of having read it early.
     */
    @Test
    void returningNothingYetIsNoSummaryYet() throws Exception {
        final AVal.Passed r = ask(List.of(R), R);
        assertEquals(Set.of("xAES"), r.consts());
        assertEquals(AVal.Completeness.EXACT, r.completeness());
        assertEquals(Set.of(), r.causes());
        assertEquals(r, ask(List.of(M, R), R));
    }

    /**
     * Another artifact's summary said to change each time it's read, as summaries changing each
     * other across artifacts would: its reader stops at the cap on interpretations in an analysis,
     * rather than being interpreted again for each change.
     */
    @Test
    void changesWithoutEndStopAtTheCap() throws Exception {
        final Analyzer analyzer = new Analyzer();
        analyzer.addClasses(tmp.resolve("app"));
        analyzer.externalReturns(new ExternalReturns() {
            private int reads;
            private boolean read;

            @Override
            public AVal.Passed returned(String call, long[] bits) {
                if (!call.equals(ALG)) {
                    return null;
                }
                read = true;
                return new AVal.Passed(Set.of("AES" + reads++ % 2), AVal.Completeness.EXACT, 0, Set.of(), 0, Set.of());
            }

            @Override
            public Collection<String> settle() {
                final boolean changed = read;
                read = false;
                return changed ? List.of(ALG) : List.of();
            }
        });
        assertTimeoutPreemptively(Duration.ofSeconds(20), () -> analyzer.analyze(analyzer.closure(List.of(Q))));
        assertFalse(analyzer.converged());
        assertEquals(1, analyzer.cappedMethods());
    }
}
