package io.github.aloubyansky.cryptid.bytecode;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;

import javax.tools.ToolProvider;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A method's analysis settles on demand the methods a call resolves to by inheritance or by its
 * receiver's class, including through JDK supertypes, so a question asked first gets the answer it
 * would get after others or from interpreting the whole JAR.
 */
class DispatchClosureTest {

    private static final String STRING = "()Ljava/lang/String;";
    private static final String INT = "()I";
    private static final List<String> STRING_METHODS = List.of(
            "app/App.inherited" + STRING,
            "app/App.implemented" + STRING,
            "app/App.inheritedThroughAbstract" + STRING,
            "app/App.overridden" + STRING,
            "app/App.throughJdkObject" + STRING,
            "app/App.builderChain" + STRING);

    @TempDir
    static Path tmp;

    @BeforeAll
    static void compile() throws Exception {
        final Path src = tmp.resolve("App.java");
        Files.writeString(src,
                """
                        package app;
                        interface Named { String name(); }
                        class Base {
                            private String name;
                            Base() { name = "AES"; }
                            String name() { return name; }
                        }
                        class Sub extends Base { }
                        class OverrideSub extends Base {
                            private String own;
                            OverrideSub() { own = "AES"; }
                            @Override String name() { return own; }
                        }
                        abstract class Middle extends Base { }
                        class Leaf extends Middle { }
                        class Impl implements Named {
                            private String name;
                            Impl() { name = "AES"; }
                            public String name() { return name; }
                        }
                        class NamedObj {
                            private String label;
                            NamedObj() { label = "AES"; }
                            @Override public String toString() { return label; }
                        }
                        class MyNumber extends Number {
                            private int bits;
                            MyNumber() { bits = 256; }
                            @Override public int intValue() { return bits; }
                            @Override public long longValue() { return bits; }
                            @Override public float floatValue() { return bits; }
                            @Override public double doubleValue() { return bits; }
                        }
                        class BaseBuilder {
                            private String alg;
                            BaseBuilder withAlg() { alg = "AES"; return this; }
                            String alg() { return alg; }
                        }
                        class SubBuilder extends BaseBuilder { }
                        interface Self { String self(); }
                        class Cyclic implements Self {
                            @Override public String self() { return App.cyclicCall(this); }
                        }
                        final class App {
                            static String inherited() { return new Sub().name(); }
                            static String implemented() { Named n = new Impl(); return n.name(); }
                            static String inheritedThroughAbstract() { Middle m = new Leaf(); return m.name(); }
                            static String overridden() { Base b = new OverrideSub(); return b.name(); }
                            static String throughJdkObject() { Object o = new NamedObj(); return o.toString(); }
                            static int throughJdkNumber() { Number n = new MyNumber(); return n.intValue(); }
                            static String builderChain() { return new SubBuilder().withAlg().alg(); }
                            static String cyclic() { return new Cyclic().self(); }
                            static String cyclicCall(Self s) { return s.self(); }
                        }
                        """);
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-g", "-d", tmp.toString(), src.toString()));
    }

    @Test
    void askedFirstGetsTheValue() {
        assertAll(STRING_METHODS.stream().map(method -> () -> {
            final Analyzer analyzer = new Analyzer();
            analyzer.addClasses(tmp);
            analyzer.analyze(analyzer.closure(List.of(method)));
            final AVal.Passed returned = analyzer.returnSummary(method);
            assertEquals(Set.of("AES"), returned.consts(), method);
            assertEquals(AVal.Completeness.EXACT, returned.completeness(), method);
            assertEquals(Set.of(), returned.causes(), method);
        }));
    }

    @Test
    void throughJdkNumberMatchesWholeJar() throws Exception {
        final String method = "app/App.throughJdkNumber" + INT;
        final Analyzer whole = new Analyzer();
        whole.addClasses(tmp);
        whole.analyze();
        final Analyzer single = new Analyzer();
        single.addClasses(tmp);
        single.analyze(single.closure(List.of(method)));
        assertEquals(whole.returnSummary(method), single.returnSummary(method), method);
    }

    @Test
    void matchesWholeJarAnalysis() throws Exception {
        final Analyzer whole = new Analyzer();
        whole.addClasses(tmp);
        whole.analyze();
        for (String method : STRING_METHODS) {
            final Analyzer single = new Analyzer();
            single.addClasses(tmp);
            single.analyze(single.closure(List.of(method)));
            assertEquals(whole.returnSummary(method), single.returnSummary(method), method);
        }
    }

    @Test
    void mutualCycleConverges() throws Exception {
        final String method = "app/App.cyclic" + STRING;
        final Analyzer analyzer = new Analyzer();
        analyzer.addClasses(tmp);
        analyzer.analyze(analyzer.closure(List.of(method)));
        assertTrue(analyzer.converged());
    }
}
