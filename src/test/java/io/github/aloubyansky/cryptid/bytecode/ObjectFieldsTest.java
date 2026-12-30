package io.github.aloubyansky.cryptid.bytecode;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

import javax.tools.ToolProvider;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Checks what the fields of the object each method creates hold, and where it was chosen. */
class ObjectFieldsTest {

    private static final String CONF = """
            package org.acme;

            class Conf implements Cloneable {
                String alg;
                Object kept;
                Conf() { }
                Conf(String alg) { this.alg = alg; }
                Conf(boolean strong) { this(strong ? "SHA-512" : "MD5"); }
                void strong() { alg = "SHA-256"; }
                void weak() { alg = "MD5"; }
                void set(String name) { setAlg(name); }
                private void setAlg(String name) { alg = name; }
                void keep() { kept = this; }
                void loop(int n, String name) { if (n > 0) { loop(n - 1, name); } else { alg = name; } }
                static void change(Conf c) { c.weak(); }
            }
            """;

    @TempDir
    Path tmp;

    /** The question of P31: what's called on one object is stored into that one only. */
    @Test
    void eachObjectHoldsWhatIsCalledOnIt() throws Exception {
        assertHeld(List.of("alg=SHA-256 in Conf.strong"), """
                static void main() { Conf c = new Conf(); c.strong(); }
                static void other() { Conf c = new Conf(); c.weak(); }
                """);
    }

    @Test
    void constructorsArgumentIsChosenAtTheCall() throws Exception {
        assertHeld(List.of("alg=SHA-1 in App.main"), """
                static void main() { new Conf("SHA-1"); }
                static void other() { new Conf("MD5"); }
                """);
    }

    /** Through a method passing it on, it's chosen where the constant is. */
    @Test
    void passedOnThroughMethods() throws Exception {
        assertHeld(List.of("alg=SHA-1 in App.name"), """
                static void main() { name(new Conf()); }
                static void name(Conf c) { c.set("SHA-1"); }
                static void other() { new Conf().set("MD5"); }
                """);
    }

    /** Selected by what the caller passes, both constants are chosen there. */
    @Test
    void constantsAnArgumentSelects() throws Exception {
        assertHeld(List.of("alg=MD5 in App.main", "alg=SHA-512 in App.main"), """
                static void main() { new Conf(true); }
                """);
    }

    @Test
    void helperGivenTheObject() throws Exception {
        assertHeld(List.of("alg=MD5 in Conf.weak", "alg=SHA-256 in Conf.strong"), """
                static void main() { Conf c = new Conf(); c.strong(); Conf.change(c); }
                """);
    }

    @Test
    void storedDirectly() throws Exception {
        assertHeld(List.of("alg=SHA-1 in App.main"), """
                static void main() { Conf c = new Conf(); c.alg = "SHA-1"; }
                static void other() { Conf c = new Conf(); c.alg = "MD5"; }
                """);
    }

    @Test
    void recursionEnds() throws Exception {
        assertHeld(List.of("alg=SHA-1 in App.main"), """
                static void main() { new Conf().loop(3, "SHA-1"); }
                static void other() { new Conf().loop(3, "MD5"); }
                """);
    }

    /** An object kept in another's field, or its own, is one of those the field holds. */
    @Test
    void objectsKeptInFields() throws Exception {
        assertHeld(List.of("alg=SHA-1 in App.main", "kept=object"), """
                static void main() { Conf c = new Conf("SHA-1"); c.kept = new Object(); }
                """);
        assertHeld(List.of("kept=object"), """
                static void main() { new Conf().keep(); }
                """);
    }

    /** What only a caller further up passes isn't chosen in the method creating the object. */
    @Test
    void passedByCallersOfTheCreatingMethod() throws Exception {
        assertHeld(List.of("alg=passed in"), """
                static Conf main(String alg) { return new Conf(alg); }
                static void other() { main("SHA-1"); }
                """);
    }

    private void assertHeld(List<String> expected, String members) throws Exception {
        final Path src = Files.createDirectories(tmp.resolve("src/org/acme"));
        Files.writeString(src.resolve("Conf.java"), CONF);
        Files.writeString(src.resolve("App.java"), "package org.acme;\nclass App {\n" + members + "}\n");
        final Path classes = Files.createDirectories(tmp.resolve("classes"));
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-g", "-d", classes.toString(),
                src.resolve("Conf.java").toString(), src.resolve("App.java").toString()));
        final Analyzer analyzer = new Analyzer();
        analyzer.addClasses(classes);
        final int[] site = { -1 };
        for (Analyzer.MethodResult m : analyzer.analyze()) {
            if (m.method().startsWith("org/acme/App.main(")) {
                for (CallSite call : m.calls()) {
                    if (call.name().equals("<init>") && call.owner().equals("org/acme/Conf")) {
                        site[0] = call.created();
                    }
                }
            }
        }
        final TreeSet<String> held = new TreeSet<>();
        for (Map.Entry<ObjectFields.Stored, AVal> e : analyzer.objectFields().of(site[0]).entrySet()) {
            final String field = e.getKey().field().substring(e.getKey().field().indexOf('.') + 1);
            for (Object c : e.getValue().consts()) {
                held.add(field + "=" + c + " in " + shortName(analyzer.methodOf(e.getKey().at())));
            }
            if (e.getValue().hasCreated()) {
                held.add(field + "=object");
            }
            if (e.getValue().params() != 0) {
                held.add(field + "=passed in");
            }
        }
        assertEquals(expected, List.copyOf(held));
    }

    private static String shortName(String method) {
        return method.substring(method.lastIndexOf('/', method.indexOf('(')) + 1, method.indexOf('('));
    }
}
