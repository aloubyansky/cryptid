package io.github.aloubyansky.cryptid.bytecode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.constant.ClassDesc;
import java.lang.constant.ConstantDescs;
import java.lang.constant.DirectMethodHandleDesc;
import java.lang.constant.DynamicCallSiteDesc;
import java.lang.constant.MethodHandleDesc;
import java.lang.constant.MethodTypeDesc;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;

import javax.tools.ToolProvider;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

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
        final AVal.Passed returned = alone.returnSummary(Q);
        assertEquals(whole.returnSummary(Q), returned);
        assertEquals(Set.of("AES"), returned.consts());
        assertEquals(AVal.Completeness.EXACT, returned.completeness());
        assertEquals(Set.of(), returned.causes());
        assertEquals(true, alone.converged());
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
            assertTrue(analyzer.failedMethods > 0, "w() fails");
            final AVal.Passed returned = analyzer.returnSummary(r);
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
        w.finished(u);
        assertTrue(w.isEmpty(), "kept key must not have registered duplicate reader");

        w.changed(15L);
        assertEquals(u, w.poll(), "added key 15 must queue the unit");
        w.finished(u);

        w.changed(40L);
        assertEquals(u, w.poll(), "added key 40 must queue the unit");
        w.finished(u);
        assertFalse(w.queued(u));
    }

    /**
     * A call on what a method calling only itself returns: no call of it returns, so the call on
     * its result is never made, and the caller gets no value, not an open one.
     */
    @Test
    void receiverNeverReturningGivesNoValue(@TempDir Path dir) throws Exception {
        final Analyzer analyzer = recursiveReceiver(dir, "self(n + 1)");
        assertNull(analyzer.returnSummary(RECURSIVE_Q));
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
        final AVal.Passed returned = analyzer.returnSummary(RECURSIVE_Q);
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

    /**
     * Releasing fixpoint-only state after {@link Analyzer#analyze} keeps settled results, return
     * and field summaries, convergence flags, and specialization working.
     */
    @Test
    void releaseFixpointPreservesSettledQueries() throws Exception {
        final Analyzer analyzer = new Analyzer();
        analyzer.addClasses(tmp);
        analyzer.analyze(analyzer.closure(List.of(Q)));
        final AVal.Passed before = analyzer.returnSummary(Q);
        final AVal.Passed fieldBefore = analyzer.fieldSummary("app/Holder.alg");
        analyzer.releaseFixpoint();

        assertEquals(before, analyzer.returnSummary(Q));
        assertEquals(fieldBefore, analyzer.fieldSummary("app/Holder.alg"));
        assertNotNull(analyzer.result(Q));
        assertTrue(analyzer.converged());
        assertEquals(0, analyzer.cappedMethods());
        assertNotNull(analyzer.specializedReturn(Q, new Object[0]));
    }

    /**
     * Released is final: settling again would start from empty state, without the questions or the
     * listeners other artifacts gave, and give wrong values quietly.
     */
    @Test
    void analyzeAfterReleaseFails() throws Exception {
        final Analyzer analyzer = new Analyzer();
        analyzer.addClasses(tmp);
        final Set<String> closure = analyzer.closure(Set.of(Q));
        analyzer.analyze(closure);
        analyzer.releaseFixpoint();
        assertThrows(IllegalStateException.class, () -> analyzer.analyze(closure));
        assertNotNull(analyzer.returnSummary(Q));
    }
}
