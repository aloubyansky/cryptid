package io.github.aloubyansky.cryptid.bytecode;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;

import javax.tools.ToolProvider;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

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
}
