package io.github.aloubyansky.cryptid.bytecode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

import javax.tools.ToolProvider;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.program.CallGraph;
import io.github.aloubyansky.cryptid.program.Hierarchy;
import io.github.aloubyansky.cryptid.program.JarCache;
import io.github.aloubyansky.cryptid.scan.BytecodeScanner;
import io.github.aloubyansky.cryptid.spec.Specs;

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
            public Summary returned(String call, long[] bits) {
                if (!call.equals(ALG)) {
                    return null;
                }
                asked.add(call);
                return made.contains(call)
                        ? new Summary(new AVal.Passed(Set.of("AES"), AVal.Completeness.EXACT, 0, Set.of(), 0, Set.of()))
                        : PENDING_SUMMARY;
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
            public Summary returned(String call, long[] bits) {
                if (!call.equals(ALG)) {
                    return null;
                }
                read = true;
                return new Summary(
                        new AVal.Passed(Set.of("AES" + reads++ % 2), AVal.Completeness.EXACT, 0, Set.of(), 0, Set.of()));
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

    /**
     * A site asked 25 questions in turn, its method read again for each as another artifact's
     * summary it reads is said to change, the last time to {@code AES} or {@code DES}: the last
     * question still gets the method interpreted, the cap counting over each question's analysis,
     * not over the site's life, or the method would stop at its 20th interpretation and the last
     * question get its old summary as final.
     */
    @Test
    void manyQuestionsEachGetFinalValue() throws Exception {
        final Analyzer analyzer = new Analyzer();
        analyzer.addClasses(tmp.resolve("app"));
        final int questions = 25;
        final Set<Object>[] alg = new Set[] { Set.of("AES") };
        analyzer.externalReturns((call, bits) -> call.equals(ALG)
                ? new ExternalReturns.Summary(new AVal.Passed(alg[0], AVal.Completeness.EXACT, 0, Set.of(), 0, Set.of()))
                : null);
        for (int k = 0; k < questions; k++) {
            if (k == questions - 1) {
                alg[0] = Set.of("AES", "DES");
            }
            analyzer.externalChanged(List.of(ALG));
            analyzer.ask(List.of(M), Workers.bit(k));
            analyzer.runQueued();
        }
        assertEquals(Set.of("AES", "DES"), analyzer.returnSummary(M).consts());
    }

    /**
     * A value lost inside another artifact's method is reported where this artifact calls it, the
     * place in its own code, with the place inside the other artifact as what it was lost through.
     */
    @Test
    void causesInsideAnotherArtifactAreReportedAtTheCall() throws Exception {
        final AVal.Unknown inner = AVal.Unknown.of(AVal.Cause.CALL, "java/lang/System.getenv", ALG, 3);
        final Analyzer analyzer = new Analyzer();
        analyzer.addClasses(tmp.resolve("app"));
        analyzer.externalReturns((call, bits) -> call.equals(ALG)
                ? new ExternalReturns.Summary(new AVal.Passed(Set.of(), AVal.Completeness.OPEN, 0, Set.of(), 0, Set.of(inner)))
                : null);
        analyzer.analyze(analyzer.closure(List.of(M)));
        final AVal.Unknown u = analyzer.returnSummary(M).causes().iterator().next();
        assertEquals(1, analyzer.returnSummary(M).causes().size());
        assertEquals(AVal.Cause.CALL, u.kind());
        assertEquals("lib/Other.alg", u.detail());
        assertEquals(M, u.method());
        assertTrue(u.line() > 0);
        assertEquals(Set.of(inner), u.via());
    }

    /**
     * A value lost in several places in another artifact is one cause at the call, through all of
     * them: the call is what the cap on causes counts, so the calls in this artifact's code aren't
     * crowded out by each pairing with every place in the other.
     */
    @Test
    void severalPlacesLostInAnotherArtifactAreOneCauseAtTheCall() throws Exception {
        final AVal.Unknown env = AVal.Unknown.of(AVal.Cause.CALL, "java/lang/System.getenv", ALG, 3);
        final AVal.Unknown nul = AVal.Unknown.of(AVal.Cause.COMPUTED, "null literal", ALG, 4);
        final Analyzer analyzer = new Analyzer();
        analyzer.addClasses(tmp.resolve("app"));
        analyzer.externalReturns((call, bits) -> call.equals(ALG)
                ? new ExternalReturns.Summary(
                        new AVal.Passed(Set.of(), AVal.Completeness.OPEN, 0, Set.of(), 0, Set.of(env, nul)))
                : null);
        analyzer.analyze(analyzer.closure(List.of(M)));
        assertEquals(1, analyzer.returnSummary(M).causes().size());
        final AVal.Unknown u = analyzer.returnSummary(M).causes().iterator().next();
        assertEquals(M, u.method());
        assertEquals(List.of(env, nul), List.copyOf(u.via()));
    }

    /**
     * When the places another artifact's method loses a value in grow between questions, the call
     * is still one cause, through all of them: what an earlier interpretation saw, merged into the
     * method's summary, isn't kept beside it as a cause of its own.
     */
    @Test
    void placesLostInAnotherArtifactGrowingStayOneCauseAtTheCall() throws Exception {
        final AVal.Unknown env = AVal.Unknown.of(AVal.Cause.CALL, "java/lang/System.getenv", ALG, 3);
        final AVal.Unknown nul = AVal.Unknown.of(AVal.Cause.COMPUTED, "null literal", ALG, 4);
        final Analyzer analyzer = new Analyzer();
        analyzer.addClasses(tmp.resolve("app"));
        final Set<AVal.Unknown>[] lost = new Set[] { Set.of(env) };
        analyzer.externalReturns((call, bits) -> call.equals(ALG)
                ? new ExternalReturns.Summary(new AVal.Passed(Set.of(), AVal.Completeness.OPEN, 0, Set.of(), 0, lost[0]))
                : null);
        for (int k = 0; k < 2; k++) {
            if (k == 1) {
                lost[0] = Set.of(env, nul);
            }
            analyzer.externalChanged(List.of(ALG));
            analyzer.ask(List.of(M), Workers.bit(k));
            analyzer.runQueued();
        }
        assertEquals(1, analyzer.returnSummary(M).causes().size(), analyzer.returnSummary(M).causes().toString());
        assertEquals(List.of(env, nul), List.copyOf(analyzer.returnSummary(M).causes().iterator().next().via()));
    }

    /**
     * A static field of another artifact whose value was lost there is reported where this
     * artifact reads it, with the place in the other artifact as what it was lost through.
     */
    @Test
    void causesOfAnotherArtifactsFieldAreReportedAtTheRead(@TempDir Path dir) throws Exception {
        final Path lib = Files.createDirectories(dir.resolve("lib"));
        final Path app = Files.createDirectories(dir.resolve("app"));
        final Path conf = dir.resolve("Conf.java");
        Files.writeString(conf, "package lib; public class Conf { public static String configured; }");
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-d", lib.toString(), conf.toString()));
        final Path reader = dir.resolve("Reader.java");
        Files.writeString(reader, "package app; class Reader { static String r() { return lib.Conf.configured; } }");
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-cp", lib.toString(), "-d", app.toString(),
                reader.toString()));
        final AVal.Unknown inner = AVal.Unknown.of(AVal.Cause.CALL, "java/lang/System.getenv", "lib/Conf.<clinit>()V", 1);
        final Analyzer analyzer = new Analyzer();
        analyzer.addClasses(app);
        analyzer.externalReturns(new ExternalReturns() {
            @Override
            public Summary returned(String call, long[] bits) {
                return null;
            }

            @Override
            public boolean inOtherArtifact(String internalName) {
                return internalName.equals("lib/Conf");
            }

            @Override
            public AVal.Passed field(String field, long[] questions) {
                return field.equals("lib/Conf.configured")
                        ? new AVal.Passed(Set.of(), AVal.Completeness.OPEN, 0, Set.of(), 0, Set.of(inner))
                        : null;
            }
        });
        final String r = "app/Reader.r()Ljava/lang/String;";
        analyzer.analyze(analyzer.closure(List.of(r)));
        final AVal.Unknown u = analyzer.returnSummary(r).causes().iterator().next();
        assertEquals(AVal.Cause.FIELD, u.kind());
        assertEquals("lib/Conf.configured", u.detail());
        assertEquals(r, u.method());
        assertEquals(Set.of(inner), u.via());
    }

    /**
     * A final method in another artifact that returns {@code this} carries {@code returnsReceiver}
     * in its summary, preserving receiver-class dispatch across fluent calls.
     */
    @Test
    void returnsReceiverPreservedAcrossArtifacts(@TempDir Path dir) throws Exception {
        final Path libDir = Files.createDirectories(dir.resolve("lib"));
        final Path appDir = Files.createDirectories(dir.resolve("app"));
        final Path baseSrc = dir.resolve("Base.java");
        Files.writeString(baseSrc, """
                package lib;
                public class Base {
                    public final Base fluent() { return this; }
                    public String name() { return "NONE"; }
                }
                """);
        assertEquals(0,
                ToolProvider.getSystemJavaCompiler().run(null, null, null, "-d", libDir.toString(), baseSrc.toString()));
        final Path subSrc = dir.resolve("Sub.java");
        Files.writeString(subSrc, """
                package app;
                import lib.Base;
                class Sub extends Base {
                    @Override public String name() { return "AES"; }
                    static String q() {
                        Base s = new Sub();
                        Base b = s.fluent();
                        return b.name();
                    }
                }
                """);
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-cp", libDir.toString(), "-d",
                appDir.toString(), subSrc.toString()));

        final Analyzer libAnalyzer = new Analyzer();
        libAnalyzer.addClasses(libDir);
        libAnalyzer.analyze();
        final String fluent = "lib/Base.fluent()Llib/Base;";
        final ExternalReturns.Summary summary = libAnalyzer.exportedSummary(fluent);
        assertTrue(summary.returnsReceiver(), "lib.Base.fluent() must report returnsReceiver");

        final Analyzer appAnalyzer = new Analyzer();
        appAnalyzer.addClasses(appDir);
        appAnalyzer.externalReturns((call, bits) -> call.equals(fluent) ? summary : null);
        final String q = "app/Sub.q()Ljava/lang/String;";
        appAnalyzer.analyze(appAnalyzer.closure(List.of(q)));
        final AVal.Passed returned = appAnalyzer.returnSummary(q);
        assertEquals(Set.of("AES"), returned.consts());
        assertEquals(AVal.Completeness.EXACT, returned.completeness());
    }

    /**
     * A factory method in another artifact carries its known allocated return classes in its
     * summary, allowing receiver-class dispatch in the caller's artifact.
     */
    @Test
    void returnedTypesPreservedAcrossArtifacts(@TempDir Path dir) throws Exception {
        final Path apiDir = Files.createDirectories(dir.resolve("api"));
        final Path libDir = Files.createDirectories(dir.resolve("lib"));
        final Path appDir = Files.createDirectories(dir.resolve("app"));
        final Path namedSrc = dir.resolve("Named.java");
        Files.writeString(namedSrc, "package api; public interface Named { String name(); }");
        assertEquals(0,
                ToolProvider.getSystemJavaCompiler().run(null, null, null, "-d", apiDir.toString(), namedSrc.toString()));
        final Path implSrc = dir.resolve("Impl.java");
        Files.writeString(implSrc, """
                package app;
                import api.Named;
                public class Impl implements Named {
                    @Override public String name() { return "SHA-256"; }
                }
                """);
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-cp", apiDir.toString(), "-d",
                appDir.toString(), implSrc.toString()));
        final Path factorySrc = dir.resolve("Factory.java");
        Files.writeString(factorySrc, """
                package lib;
                import api.Named;
                import app.Impl;
                public final class Factory {
                    public static Named make() { return new Impl(); }
                }
                """);
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-cp",
                apiDir + ":" + appDir, "-d", libDir.toString(), factorySrc.toString()));
        final Path callerSrc = dir.resolve("Caller.java");
        Files.writeString(callerSrc, """
                package app;
                import api.Named;
                import lib.Factory;
                final class Caller {
                    static String q() {
                        Named n = Factory.make();
                        return n.name();
                    }
                }
                """);
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-cp",
                apiDir + ":" + libDir + ":" + appDir, "-d", appDir.toString(), callerSrc.toString()));

        final Analyzer libAnalyzer = new Analyzer();
        libAnalyzer.addClasses(libDir);
        libAnalyzer.analyze();
        final String make = "lib/Factory.make()Lapi/Named;";
        final ExternalReturns.Summary summary = libAnalyzer.exportedSummary(make);
        assertEquals(Set.of("app/Impl"), summary.returnedTypes());

        final Analyzer appAnalyzer = new Analyzer();
        appAnalyzer.addClasses(appDir);
        appAnalyzer.externalReturns((call, bits) -> call.equals(make) ? summary : null);
        final String q = "app/Caller.q()Ljava/lang/String;";
        appAnalyzer.analyze(appAnalyzer.closure(List.of(q)));
        final AVal.Passed returned = appAnalyzer.returnSummary(q);
        assertEquals(Set.of("SHA-256"), returned.consts());
        assertEquals(AVal.Completeness.EXACT, returned.completeness());
    }

    /**
     * A method's returned classes are published only when every object it may return is an
     * allocation of a known class: one returning a field nothing is known about, or an object made
     * by reflection, besides {@code new Sha()} publishes none, or a caller would dispatch on
     * {@code Sha} alone.
     */
    @Test
    void returnedTypesNeedEveryReturnKnown(@TempDir Path dir) throws Exception {
        final Path apiDir = Files.createDirectories(dir.resolve("api"));
        final Path appDir = Files.createDirectories(dir.resolve("app"));
        final Path libDir = Files.createDirectories(dir.resolve("lib"));
        compilePartlyKnown(dir, apiDir, appDir, libDir);
        final Analyzer lib = new Analyzer();
        lib.addClasses(libDir);
        lib.analyze();
        assertEquals(Set.of(), lib.exportedSummary(VIA_FIELD).returnedTypes());
        assertEquals(Set.of(), lib.exportedSummary(VIA_PROPERTY).returnedTypes());
        assertEquals(Set.of("app/Sha"), lib.exportedSummary(MAKE_SHA).returnedTypes());
    }

    /**
     * A call on what another artifact's method returns, a field nothing is known about or a
     * {@code new Sha()}, isn't dispatched on {@code Sha} alone: its result stays open.
     */
    @Test
    void dispatchOnPartlyKnownReturnStaysOpen(@TempDir Path dir) throws Exception {
        final Path apiDir = Files.createDirectories(dir.resolve("api"));
        final Path appDir = Files.createDirectories(dir.resolve("app"));
        final Path libDir = Files.createDirectories(dir.resolve("lib"));
        compilePartlyKnown(dir, apiDir, appDir, libDir);
        final Analyzer lib = new Analyzer();
        lib.addClasses(libDir);
        lib.analyze();
        final ExternalReturns.Summary summary = lib.exportedSummary(VIA_FIELD);
        final Analyzer app = new Analyzer();
        app.addClasses(appDir);
        app.externalReturns((call, bits) -> call.equals(VIA_FIELD) ? summary : null);
        final String c = "app/Caller.c()Ljava/lang/String;";
        app.analyze(app.closure(List.of(c)));
        final AVal.Passed returned = app.returnSummary(c);
        assertEquals(AVal.Completeness.OPEN, returned.completeness());
        assertFalse(returned.causes().isEmpty());
    }

    /**
     * Within one artifact too: a receiver that may be a field nothing is known about or a
     * {@code new Sha()} isn't dispatched on {@code Sha} alone, the field possibly holding the
     * other implementation, {@code Md}, which nothing here creates.
     */
    @Test
    void localDispatchOnPartlyKnownReceiverStaysOpen(@TempDir Path dir) throws Exception {
        final Path src = dir.resolve("L.java");
        Files.writeString(src, """
                package app;
                interface Digest { String alg(); }
                class Sha implements Digest { public String alg() { return "SHA-256"; } }
                class Md implements Digest { public String alg() { return "MD5"; } }
                final class L {
                    static Digest cached;
                    static String d(boolean b) { Digest x = b ? cached : new Sha(); return x.alg(); }
                }
                """);
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-d", dir.toString(), src.toString()));
        final Analyzer analyzer = new Analyzer();
        analyzer.addClasses(dir);
        final String d = "app/L.d(Z)Ljava/lang/String;";
        analyzer.analyze(analyzer.closure(List.of(d)));
        final AVal.Passed returned = analyzer.returnSummary(d);
        assertTrue(returned.completeness() == AVal.Completeness.OPEN || returned.consts().contains("MD5"),
                "not SHA-256 alone: " + returned);
    }

    /**
     * A receiver that may be a {@code new Sha()} or what another artifact's method returns, an
     * object it made whose class its summary doesn't name, {@code Md} passed through a method of
     * its own, isn't dispatched on {@code Sha} alone: the summary's cause, an object made there,
     * says nothing of its class here.
     */
    @Test
    void localDispatchOnAnotherArtifactsObjectOfUnnamedClassStaysOpen(@TempDir Path dir) throws Exception {
        final Path apiDir = Files.createDirectories(dir.resolve("api"));
        final Path appDir = Files.createDirectories(dir.resolve("app"));
        final Path libDir = Files.createDirectories(dir.resolve("lib"));
        final Path digest = dir.resolve("Digest.java");
        Files.writeString(digest, "package api; public interface Digest { String alg(); }");
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-d", apiDir.toString(), digest.toString()));
        final Path f = dir.resolve("F.java");
        Files.writeString(f, """
                package lib;
                import api.Digest;
                class Md implements Digest { public String alg() { return "MD5"; } }
                public final class F {
                    static Digest id(Digest d) { return d; }
                    public static Digest wrapped() { return id(new Md()); }
                }
                """);
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-cp", apiDir.toString(), "-d",
                libDir.toString(), f.toString()));
        final Path c = dir.resolve("C.java");
        Files.writeString(c, """
                package app;
                import api.Digest;
                class Sha implements Digest { public String alg() { return "SHA-256"; } }
                final class C {
                    static String c(boolean b) { Digest x = b ? new Sha() : lib.F.wrapped(); return x.alg(); }
                }
                """);
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-cp", apiDir + ":" + libDir, "-d",
                appDir.toString(), c.toString()));
        final Analyzer lib = new Analyzer();
        lib.addClasses(libDir);
        lib.analyze();
        final String wrapped = "lib/F.wrapped()Lapi/Digest;";
        final ExternalReturns.Summary summary = lib.exportedSummary(wrapped);
        assertEquals(Set.of(), summary.returnedTypes());
        final Analyzer app = new Analyzer();
        app.addClasses(appDir);
        app.externalReturns((call, bits) -> call.equals(wrapped) ? summary : null);
        final String cm = "app/C.c(Z)Ljava/lang/String;";
        app.analyze(app.closure(List.of(cm)));
        final AVal.Passed returned = app.returnSummary(cm);
        assertTrue(returned.completeness() == AVal.Completeness.OPEN || returned.consts().contains("MD5"),
                "not SHA-256 alone: " + returned);
    }

    private static final String VIA_FIELD = "lib/F.viaField()Lapi/Digest;";
    private static final String VIA_PROPERTY = "lib/F.viaProperty()Lapi/Digest;";
    private static final String MAKE_SHA = "lib/F.make()Lapi/Digest;";

    /** api: {@code Digest}; app: {@code Sha} and {@code Caller.c()}; lib: {@code F}'s factories. */
    private static void compilePartlyKnown(Path dir, Path apiDir, Path appDir, Path libDir) throws Exception {
        final Path digest = dir.resolve("Digest.java");
        Files.writeString(digest, "package api; public interface Digest { String alg(); }");
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-d", apiDir.toString(), digest.toString()));
        final Path sha = dir.resolve("Sha.java");
        Files.writeString(sha, """
                package app;
                public class Sha implements api.Digest { public String alg() { return "SHA-256"; } }
                """);
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-cp", apiDir.toString(), "-d",
                appDir.toString(), sha.toString()));
        final Path f = dir.resolve("F.java");
        Files.writeString(f, """
                package lib;
                import api.Digest;
                import app.Sha;
                public final class F {
                    public static Digest cached;
                    public static Digest viaField() { return cached != null ? cached : new Sha(); }
                    public static Digest viaProperty() { return System.getProperty("d") != null ? (Digest) load() : new Sha(); }
                    public static Digest make() { return new Sha(); }
                    static Object load() {
                        try {
                            return Class.forName(System.getProperty("d")).getDeclaredConstructor().newInstance();
                        } catch (Exception e) {
                            return null;
                        }
                    }
                }
                """);
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-cp", apiDir + ":" + appDir, "-d",
                libDir.toString(), f.toString()));
        final Path caller = dir.resolve("Caller.java");
        Files.writeString(caller, """
                package app;
                final class Caller {
                    static String c() { return lib.F.viaField().alg(); }
                }
                """);
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-cp",
                apiDir + ":" + libDir + ":" + appDir, "-d", appDir.toString(), caller.toString()));
    }

    /**
     * A static String field computed in another artifact's {@code <clinit>} is resolved across
     * artifacts through {@link DemandCallIndex}, both for {@code ClientReturns} and for sites.
     */
    @Test
    void staticFieldResolvedAcrossArtifacts(@TempDir Path dir) throws Exception {
        final Path libDir = Files.createDirectories(dir.resolve("lib"));
        final Path appDir = Files.createDirectories(dir.resolve("app"));
        final Path constSrc = dir.resolve("Constants.java");
        Files.writeString(constSrc, """
                package lib;
                public final class Constants {
                    private static String compute() { return "AES"; }
                    public static final String ALG = compute();
                }
                """);
        assertEquals(0,
                ToolProvider.getSystemJavaCompiler().run(null, null, null, "-d", libDir.toString(), constSrc.toString()));
        final Path appSrc = dir.resolve("Reader.java");
        Files.writeString(appSrc, """
                package app;
                public final class Reader {
                    static void sink(String s) {}
                    public static String read() {
                        sink(lib.Constants.ALG);
                        return lib.Constants.ALG;
                    }
                }
                """);
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-cp", libDir.toString(), "-d",
                appDir.toString(), appSrc.toString()));

        final Path libJar = dir.resolve("lib.jar");
        final Path appJar = dir.resolve("app.jar");
        packJar(libDir, libJar);
        packJar(appDir, appJar);

        try (JarCache cache = new JarCache()) {
            final ArtifactCoordinates libCoords = new ArtifactCoordinates("g", "lib", null, "jar", "1");
            final ArtifactCoordinates appCoords = new ArtifactCoordinates("g", "app", null, "jar", "1");
            final List<String> order = List.of(appCoords.path(), libCoords.path());
            final Hierarchy hierarchy = new Hierarchy(order);
            final Set<String> classes = new HashSet<>();
            classes.addAll(cache.classNames(libJar));
            classes.addAll(cache.classNames(appJar));
            final CallGraph graph = new CallGraph(classes, hierarchy);
            final BytecodeScanner reader = new BytecodeScanner(Specs.load());
            reader.read(libJar, libCoords, cache, hierarchy, graph);
            reader.read(appJar, appCoords, cache, hierarchy, graph);
            graph.finish();
            final Map<String, DemandCallIndex.Source> sources = Map.of(
                    libCoords.path(), new DemandCallIndex.Source(libCoords, libJar),
                    appCoords.path(), new DemandCallIndex.Source(appCoords, appJar));
            final DemandCallIndex index = new DemandCallIndex(classes, hierarchy, graph, sources, cache);

            // ClientReturns path (Phase B)
            final Analyzer client = new Analyzer();
            client.addJar(appJar, cache);
            client.externalReturns(index.returns(appCoords.path()));
            final String read = "app/Reader.read()Ljava/lang/String;";
            client.analyze(client.closure(List.of(read)));
            final AVal.Passed clientResult = client.returnSummary(read);
            assertEquals(Set.of("AES"), clientResult.consts());
            assertEquals(AVal.Completeness.EXACT, clientResult.completeness());

            // SiteReturns path (DemandCallIndex worker site)
            final List<Callers.Hit> hits = index.resolve("app/Reader.sink(Ljava/lang/String;)V", 1L, null);
            assertEquals(1, hits.size());
            assertEquals("AES", hits.get(0).value());
            assertFalse(hits.get(0).open());
        }
    }

    /**
     * A non-final virtual/interface method in another artifact is resolved across artifacts when
     * the receiver's concrete class is known (both from {@code new} and from a cross-artifact
     * factory's {@code returnedTypes}).
     */
    @Test
    void dispatchedCallResolvedAcrossArtifacts(@TempDir Path dir) throws Exception {
        final Path libDir = Files.createDirectories(dir.resolve("lib"));
        final Path appDir = Files.createDirectories(dir.resolve("app"));
        final Path libSrc = dir.resolve("Named.java");
        Files.writeString(libSrc, """
                package lib;
                public interface Named { String name(); }
                """);
        final Path implSrc = dir.resolve("Impl.java");
        Files.writeString(implSrc, """
                package lib;
                public class Impl implements Named {
                    @Override public String name() { return "AES-GCM"; }
                }
                """);
        final Path factorySrc = dir.resolve("Factory.java");
        Files.writeString(factorySrc, """
                package lib;
                public final class Factory {
                    public static Named make() { return new Impl(); }
                }
                """);
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-d", libDir.toString(),
                libSrc.toString(), implSrc.toString(), factorySrc.toString()));
        final Path appSrc = dir.resolve("Caller.java");
        Files.writeString(appSrc, """
                package app;
                import lib.Factory;
                import lib.Impl;
                import lib.Named;
                public final class Caller {
                    static void sink(String s) {}
                    public static String direct() {
                        Named n = new Impl();
                        return n.name();
                    }
                    public static String viaFactory() {
                        Named n = Factory.make();
                        sink(n.name());
                        return n.name();
                    }
                }
                """);
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-cp", libDir.toString(), "-d",
                appDir.toString(), appSrc.toString()));

        final Path libJar = dir.resolve("lib.jar");
        final Path appJar = dir.resolve("app.jar");
        packJar(libDir, libJar);
        packJar(appDir, appJar);

        try (JarCache cache = new JarCache()) {
            final ArtifactCoordinates libCoords = new ArtifactCoordinates("g", "lib", null, "jar", "1");
            final ArtifactCoordinates appCoords = new ArtifactCoordinates("g", "app", null, "jar", "1");
            final List<String> order = List.of(appCoords.path(), libCoords.path());
            final Hierarchy hierarchy = new Hierarchy(order);
            final Set<String> classes = new HashSet<>();
            classes.addAll(cache.classNames(libJar));
            classes.addAll(cache.classNames(appJar));
            final CallGraph graph = new CallGraph(classes, hierarchy);
            final BytecodeScanner reader = new BytecodeScanner(Specs.load());
            reader.read(libJar, libCoords, cache, hierarchy, graph);
            reader.read(appJar, appCoords, cache, hierarchy, graph);
            graph.finish();
            final Map<String, DemandCallIndex.Source> sources = Map.of(
                    libCoords.path(), new DemandCallIndex.Source(libCoords, libJar),
                    appCoords.path(), new DemandCallIndex.Source(appCoords, appJar));
            final DemandCallIndex index = new DemandCallIndex(classes, hierarchy, graph, sources, cache);

            // ClientReturns path: both direct new and cross-artifact factory
            final Analyzer client = new Analyzer();
            client.addJar(appJar, cache);
            client.externalReturns(index.returns(appCoords.path()));
            final String direct = "app/Caller.direct()Ljava/lang/String;";
            final String viaFactory = "app/Caller.viaFactory()Ljava/lang/String;";
            client.analyze(client.closure(List.of(direct, viaFactory)));
            assertEquals(Set.of("AES-GCM"), client.returnSummary(direct).consts());
            assertEquals(AVal.Completeness.EXACT, client.returnSummary(direct).completeness());
            assertEquals(Set.of("AES-GCM"), client.returnSummary(viaFactory).consts());
            assertEquals(AVal.Completeness.EXACT, client.returnSummary(viaFactory).completeness());

            // SiteReturns path
            final List<Callers.Hit> hits = index.resolve("app/Caller.sink(Ljava/lang/String;)V", 1L, null);
            assertEquals(1, hits.size());
            assertEquals("AES-GCM", hits.get(0).value());
            assertFalse(hits.get(0).open());
        }
    }

    /** Packs all {@code .class} files under {@code root} into {@code jar}. */
    private static void packJar(Path root, Path jar) throws Exception {
        try (JarOutputStream out = new JarOutputStream(Files.newOutputStream(jar))) {
            try (var stream = Files.walk(root)) {
                for (Path p : stream.filter(Files::isRegularFile).toList()) {
                    final String name = root.relativize(p).toString().replace('\\', '/');
                    out.putNextEntry(new JarEntry(name));
                    out.write(Files.readAllBytes(p));
                    out.closeEntry();
                }
            }
        }
    }
}
