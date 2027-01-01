package io.github.aloubyansky.cryptid.bytecode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.constant.ClassDesc;
import java.lang.constant.ConstantDescs;
import java.lang.constant.DirectMethodHandleDesc;
import java.lang.constant.DynamicCallSiteDesc;
import java.lang.constant.MethodHandleDesc;
import java.lang.constant.MethodTypeDesc;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Collection;
import java.util.List;
import java.util.Set;
import java.util.function.Supplier;

import javax.tools.ToolProvider;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.aloubyansky.cryptid.Limits;
import io.github.aloubyansky.cryptid.program.JarModels;
import io.smallrye.classfile.ClassFile;

/**
 * A value read before what it depends on is interpreted counts as nothing yet, not open: the
 * reader is interpreted again once it's known, and keeps no trace of having read it early.
 */
class WorklistTest {

    private static final String Q = "app/App.q()Ljava/lang/String;";

    @TempDir
    static Path tmp;

    @BeforeAll
    static void compile() throws Exception {
        final Path src = tmp.resolve("App.java");
        // name() is found by the receiver's class, and reads a field only q() writes, after the call
        Files.writeString(src, """
                package app;
                class Holder { static String alg; }
                interface Named { String name(); }
                class Impl implements Named { public String name() { return Holder.alg; } }
                final class App {
                    static String q() {
                        Named n = new Impl();
                        String r = n.name();
                        Holder.alg = "AES";
                        return r;
                    }
                }
                """);
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-g", "-d", tmp.toString(), src.toString()));
    }

    @Test
    void fieldWrittenByItsReadersCaller() throws Exception {
        final Analyzer alone = new Analyzer();
        alone.addClasses(tmp);
        alone.analyze(alone.closure(List.of(Q)));
        final Analyzer whole = new Analyzer();
        whole.addClasses(tmp);
        whole.analyze();
        final AVal returned = alone.returned(Q);
        assertEquals(whole.returned(Q), returned);
        assertEquals(Set.of("AES"), returned.consts());
        assertEquals(AVal.Completeness.EXACT, returned.completeness());
        assertEquals(Set.of(), returned.causes());
        assertEquals(0, alone.cappedMethods());
    }

    /**
     * A field read as nothing yet, its only writer then failing before storing it: the reader is
     * interpreted again, reading a field nothing stored into, rather than keeping nothing yet.
     * The writer calls the reader, so either may be interpreted first.
     */
    @Test
    void fieldWhoseWriterFails(@TempDir Path dir) throws Exception {
        final Path src = dir.resolve("Reader.java");
        Files.writeString(src, """
                package app;
                class Holder { static String alg; }
                class Reader { static String r() { return Holder.alg; } }
                """);
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-d", dir.toString(), src.toString()));
        // w() calls r(), then concatenates by a recipe naming a constant the call site doesn't have,
        // failing its interpretation, before storing the field
        final MethodTypeDesc string = MethodTypeDesc.of(ConstantDescs.CD_String);
        final DynamicCallSiteDesc concat = DynamicCallSiteDesc.of(
                MethodHandleDesc.ofMethod(DirectMethodHandleDesc.Kind.STATIC,
                        ClassDesc.of("java.lang.invoke.StringConcatFactory"),
                        "makeConcatWithConstants",
                        MethodTypeDesc.of(ConstantDescs.CD_CallSite, ConstantDescs.CD_MethodHandles_Lookup,
                                ConstantDescs.CD_String, ConstantDescs.CD_MethodType, ConstantDescs.CD_String,
                                ConstantDescs.CD_Object.arrayType())),
                "concat", string, "\u0002");
        final byte[] writer = ClassFile.of(ClassFile.StackMapsOption.DROP_STACK_MAPS).build(ClassDesc.of("app.Writer"),
                cb -> cb.withMethod("w", string, ClassFile.ACC_STATIC, mb -> mb.withCode(c -> c
                        .invokestatic(ClassDesc.of("app.Reader"), "r", string)
                        .pop()
                        .invokedynamic(concat)
                        .pop()
                        .ldc("AES").putstatic(ClassDesc.of("app.Holder"), "alg", ConstantDescs.CD_String)
                        .aconst_null().areturn())));
        Files.write(dir.resolve("app/Writer.class"), writer);
        final String r = "app/Reader.r()Ljava/lang/String;";
        for (String asked : List.of(r, "app/Writer.w()Ljava/lang/String;")) {
            final Analyzer analyzer = new Analyzer();
            analyzer.addClasses(dir);
            analyzer.analyze(analyzer.closure(List.of(asked)));
            assertTrue(analyzer.failed("app/Writer.w()Ljava/lang/String;"), "w() fails");
            final AVal returned = analyzer.returned(r);
            assertNotNull(returned, "a summary for " + r + ", asking " + asked);
            assertEquals(AVal.Completeness.OPEN, returned.completeness(), "asking " + asked);
            assertEquals(AVal.Cause.FIELD, returned.causes().iterator().next().kind(), "asking " + asked);
        }
    }

    @Test
    void readsDiffUpdatesOnlyChangedKeys() {
        final Worklist w = new Worklist();
        final int u = w.unit("app/A.m()V", null, null);
        final long[] first = { 10L, 20L, 30L };
        w.reads(u, new long[0], first);

        // key 20 stays, 10 and 30 removed, 15 and 40 added
        final long[] second = { 15L, 20L, 40L };
        w.reads(u, first, second);

        w.changed(10L);
        w.changed(30L);
        assertTrue(w.isEmpty(), "removed keys must not queue the unit");

        w.changed(20L);
        assertEquals(u, w.poll(), "kept key must still queue the unit");
        assertTrue(w.isEmpty(), "kept key must not have registered duplicate reader");

        w.changed(15L);
        assertEquals(u, w.poll(), "added key 15 must queue the unit");

        w.changed(40L);
        assertEquals(u, w.poll(), "added key 40 must queue the unit");
        assertFalse(w.queued(u));
    }

    /**
     * A call on what a method calling only itself returns: no call of it returns, so the call on
     * its result is never made, and the caller gets no value, not an open one.
     */
    @Test
    void receiverNeverReturningGivesNoValue(@TempDir Path dir) throws Exception {
        final Analyzer analyzer = recursiveReceiver(dir, "self(n + 1)");
        assertNull(analyzer.returned(RECURSIVE_Q));
        final AVal returned = analyzer.result(RECURSIVE_Q).returned();
        assertEquals(Set.of(), returned.consts());
        assertEquals(AVal.Completeness.EXACT, returned.completeness());
        assertEquals(Set.of(), returned.causes());
    }

    /**
     * A call on what a recursive method returns, a {@code new K()} once it stops: the receiver,
     * nothing yet while the method is interpreted, is then its objects, so {@code toString()} is
     * dispatched on {@code K} and gives exactly {@code AES}, nothing of the passes before kept.
     */
    @Test
    void recursiveReceiverDispatchedOnceKnown(@TempDir Path dir) throws Exception {
        final Analyzer analyzer = recursiveReceiver(dir, "new K()");
        final AVal returned = analyzer.returned(RECURSIVE_Q);
        assertNotNull(returned, "a summary for " + RECURSIVE_Q);
        assertEquals(Set.of("AES"), returned.consts());
        assertEquals(AVal.Completeness.EXACT, returned.completeness());
        assertEquals(Set.of(), returned.causes());
    }

    private static final String RECURSIVE_Q = "app/P.q()Ljava/lang/String;";

    /** {@code P.q()} calls {@code toString()} on {@code self(1)}, which returns {@code stop} when {@code n} isn't positive. */
    private static Analyzer recursiveReceiver(Path dir, String stop) throws Exception {
        final Path src = dir.resolve("P.java");
        Files.writeString(src, """
                package app;
                class K { public String toString() { return "AES"; } }
                class P {
                    static Object self(int n) { return n > 0 ? self(n - 1) : %s; }
                    static String q() { return self(1).toString(); }
                }
                """.formatted(stop));
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-d", dir.toString(), src.toString()));
        final Analyzer analyzer = new Analyzer();
        analyzer.addClasses(dir);
        analyzer.analyze(analyzer.closure(List.of(RECURSIVE_Q)));
        return analyzer;
    }

    private static final String HELD_Q = "app/U.q()Ljava/lang/String;";

    /** {@code U.q()} reads a field of an object it creates, whose value is said to change as it's read. */
    private static Analyzer readerOfHeld(Path dir, Supplier<AVal> held) throws Exception {
        final Path src = dir.resolve("U.java");
        Files.writeString(src, """
                package app;
                class Conf { String alg; Conf() { alg = "DES"; } }
                class U { static String q() { return new Conf().alg; } }
                """);
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-d", dir.toString(), src.toString()));
        final JarModels models = new JarModels();
        models.addClasses(dir);
        return new Analyzer(models, new Deferred() {
            @Override
            public AVal held(String method, String field, Collection<Integer> objects, AVal value) {
                return held.get();
            }
        }, new LimitMeter(Limits.defaults()));
    }

    /**
     * A value said to change each time it's read: its reader stops at the cap on interpretations,
     * rather than being interpreted again for each change.
     */
    @Test
    void changesWithoutEndStopAtTheCap(@TempDir Path dir) throws Exception {
        final int[] reads = { 0 };
        final Analyzer analyzer = readerOfHeld(dir, () -> AVal.constant("AES" + reads[0]++ % 2));
        assertTimeoutPreemptively(Duration.ofSeconds(20), () -> {
            analyzer.ask(List.of(HELD_Q));
            for (int before = -1; before != reads[0];) {
                before = reads[0];
                analyzer.runQueued();
                analyzer.heldChanged(List.of("app/Conf.alg"));
            }
        });
        assertEquals(1, analyzer.cappedMethods());
        // what it gave is kept once it's interpreted that often, so either value is known
        assertEquals(Set.of("AES0", "AES1"), analyzer.returned(HELD_Q).consts());
    }

    /**
     * A method read again in each of 25 rounds, what it reads changing in each: the last round still
     * gets it interpreted, the cap counting from when methods are asked for, not over the
     * analyzer's life, or the method would stop at its 20th interpretation and the last round get its
     * old result as final.
     */
    @Test
    void manyRoundsEachGetFinalValue(@TempDir Path dir) throws Exception {
        final AVal[] alg = { AVal.constant("AES") };
        final Analyzer analyzer = readerOfHeld(dir, () -> alg[0]);
        for (int k = 0; k < 25; k++) {
            if (k == 24) {
                alg[0] = AVal.constant("DES");
            }
            analyzer.heldChanged(List.of("app/Conf.alg"));
            analyzer.ask(List.of(HELD_Q));
            analyzer.runQueued();
        }
        // and the latest replaces what was given before
        assertEquals(Set.of("DES"), analyzer.returned(HELD_Q).consts());
        assertEquals(0, analyzer.cappedMethods());
    }

    /**
     * A question about the object a call is made on isn't counted as the caller reading a field of
     * an object of unknown origin: the count is of what the methods read, whatever is asked later.
     */
    @Test
    void questionsAreNotCountedAsReads(@TempDir Path dir) throws Exception {
        final Path src = dir.resolve("H.java");
        Files.writeString(src, """
                package app;
                class H {
                    Object alg;
                    H(Object alg) { this.alg = alg; }
                    Object alg() { return alg; }
                    static void c() { ((H) System.getProperties().get("h")).alg(); }
                }
                """);
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-d", dir.toString(), src.toString()));
        final JarModels models = new JarModels();
        models.addClasses(dir);
        final Analyzer analyzer = new Analyzer(models);
        final String c = "app/H.c()V";
        analyzer.analyze(analyzer.closure(List.of(c)));
        final CallSite call = analyzer.result(c).calls().stream().filter(s -> s.name.equals("alg")).findFirst().orElseThrow();
        assertEquals(0, analyzer.closureResults(List.of(c), models).unknownOriginReads());
        assertEquals(Set.of(), analyzer.onReceiver(
                new AVal.StoredParam("app/H.<init>(Ljava/lang/Object;)V", 0, List.of(AVal.RECEIVER)), call, c));
        assertEquals(0, analyzer.closureResults(List.of(c), models).unknownOriginReads());
    }
}
