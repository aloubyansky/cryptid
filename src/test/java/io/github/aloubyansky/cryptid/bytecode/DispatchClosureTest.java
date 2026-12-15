package io.github.aloubyansky.cryptid.bytecode;

import static org.junit.jupiter.api.Assertions.assertAll;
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
 * A method's closure has the methods a call may run by its receiver's class, inherited or
 * implemented, so a question asked first gets the answer it would get after others.
 */
class DispatchClosureTest {

    private static final String STRING = "()Ljava/lang/String;";
    /** Each calls a getter of a field, found by the receiver's class. */
    private static final List<String> METHODS = List.of("app/App.inherited" + STRING, "app/App.implemented" + STRING,
            "app/App.inheritedThroughAbstract" + STRING);

    @TempDir
    static Path tmp;

    @BeforeAll
    static void compile() throws Exception {
        final Path src = tmp.resolve("App.java");
        Files.writeString(src,
                """
                        package app;
                        interface Named { String name(); }
                        class Base { private String name; Base() { name = "AES"; } String name() { return name; } }
                        class Sub extends Base { }
                        abstract class Middle extends Base { }
                        class Leaf extends Middle { }
                        class Impl implements Named { private String name; Impl() { name = "AES"; } public String name() { return name; } }
                        final class App {
                            static String inherited() { return new Sub().name(); }
                            static String implemented() { Named n = new Impl(); return n.name(); }
                            static String inheritedThroughAbstract() { Middle m = new Leaf(); return m.name(); }
                        }
                        """);
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-g", "-d", tmp.toString(), src.toString()));
    }

    @Test
    void askedFirstGetsTheValue() {
        assertAll(METHODS.stream().map(method -> () -> {
            final Analyzer analyzer = new Analyzer();
            analyzer.addClasses(tmp);
            analyzer.analyze(analyzer.closure(List.of(method)));
            final AVal.Passed returned = analyzer.returnSummary(method);
            assertEquals(Set.of("AES"), returned.consts(), method);
            assertEquals(AVal.Completeness.EXACT, returned.completeness(), method);
            assertEquals(Set.of(), returned.causes(), method);
        }));
    }
}
