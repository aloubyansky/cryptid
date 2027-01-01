package io.github.aloubyansky.cryptid.bytecode;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.InputArtifact;
import io.github.aloubyansky.cryptid.Limits;
import io.github.aloubyansky.cryptid.TestJars;
import io.github.aloubyansky.cryptid.program.JarCache;
import io.github.aloubyansky.cryptid.program.Program;
import io.github.aloubyansky.cryptid.program.Programs;

/**
 * Checks what the fields of the object {@code App.main} creates hold, and where it was chosen, with the
 * object's class in the application's JAR or in another.
 */
class StoresAtCallsTest {

    private static final ArtifactCoordinates APP = new ArtifactCoordinates("org.acme", "app", null, "jar", "1");
    private static final ArtifactCoordinates LIB = new ArtifactCoordinates("org.acme", "lib", null, "jar", "1");

    private static final String CONF = """
            package lib;

            public class Conf {
                public String alg;
                public Object kept;
                public Conf() { }
                public Conf(String alg) { this.alg = alg; }
                public Conf(boolean strong) { this(strong ? "SHA-512" : "MD5"); }
                public void strong() { alg = "SHA-256"; }
                public void weak() { alg = "MD5"; }
                public void set(String name) { setAlg(name); }
                private void setAlg(String name) { alg = name; }
                public void keep() { kept = this; }
                public void loop(int n, String name) { if (n > 0) { loop(n - 1, name); } else { alg = name; } }
                public static void change(Conf c) { c.weak(); }
            }
            """;

    @TempDir
    Path tmp;

    /** The question of P31: what's called on one object is stored into that one only. */
    @ParameterizedTest
    @ValueSource(booleans = { false, true })
    void eachObjectHoldsWhatIsCalledOnIt(boolean apart) throws Exception {
        assertAlg(apart, List.of("SHA-256 in Conf.strong"), """
                static void main() { Conf c = new Conf(); c.strong(); }
                static void other() { Conf c = new Conf(); c.weak(); }
                """);
    }

    @ParameterizedTest
    @ValueSource(booleans = { false, true })
    void constructorsArgumentIsChosenAtTheCall(boolean apart) throws Exception {
        assertAlg(apart, List.of("SHA-1 in App.main"), """
                static void main() { new Conf("SHA-1"); }
                static void other() { new Conf("MD5"); }
                """);
    }

    /** Through a method passing it on, it's chosen where the constant is. */
    @ParameterizedTest
    @ValueSource(booleans = { false, true })
    void passedOnThroughMethods(boolean apart) throws Exception {
        assertAlg(apart, List.of("SHA-1 in App.name"), """
                static void main() { name(new Conf()); }
                static void name(Conf c) { c.set("SHA-1"); }
                static void other() { new Conf().set("MD5"); }
                """);
    }

    /** Selected by what the caller passes, both constants are chosen there. */
    @ParameterizedTest
    @ValueSource(booleans = { false, true })
    void constantsAnArgumentSelects(boolean apart) throws Exception {
        assertAlg(apart, List.of("MD5 in App.main", "SHA-512 in App.main"), """
                static void main() { new Conf(true); }
                """);
    }

    @ParameterizedTest
    @ValueSource(booleans = { false, true })
    void helperGivenTheObject(boolean apart) throws Exception {
        assertAlg(apart, List.of("MD5 in Conf.weak", "SHA-256 in Conf.strong"), """
                static void main() { Conf c = new Conf(); c.strong(); Conf.change(c); }
                """);
    }

    @ParameterizedTest
    @ValueSource(booleans = { false, true })
    void storedDirectly(boolean apart) throws Exception {
        assertAlg(apart, List.of("SHA-1 in App.main"), """
                static void main() { Conf c = new Conf(); c.alg = "SHA-1"; }
                static void other() { Conf c = new Conf(); c.alg = "MD5"; }
                """);
    }

    @ParameterizedTest
    @ValueSource(booleans = { false, true })
    void recursionEnds(boolean apart) throws Exception {
        assertAlg(apart, List.of("SHA-1 in App.main"), """
                static void main() { new Conf().loop(3, "SHA-1"); }
                static void other() { new Conf().loop(3, "MD5"); }
                """);
    }

    /** An object kept in another's field, or its own, is one of those the field holds. */
    @ParameterizedTest
    @ValueSource(booleans = { false, true })
    void objectsKeptInFields(boolean apart) throws Exception {
        assertHeld(apart, "kept", List.of("object"), """
                static void main() { Conf c = new Conf("SHA-1"); c.kept = new Object(); }
                """);
    }

    @ParameterizedTest
    @ValueSource(booleans = { false, true })
    void objectKeepingItself(boolean apart) throws Exception {
        assertHeld(apart, "kept", List.of("object"), """
                static void main() { new Conf().keep(); }
                """);
    }

    /** What callers of the method creating the object pass: each caller's, as it's one object (P34). */
    @ParameterizedTest
    @ValueSource(booleans = { false, true })
    void passedByCallersOfTheCreatingMethod(boolean apart) throws Exception {
        assertAlg(apart, List.of("MD5 in App.b", "SHA-1 in App.a"), """
                static Conf main(String alg) { return new Conf(alg); }
                static void a() { main("SHA-1"); }
                static void b() { main("MD5"); }
                """);
    }

    /** A call that may run several methods stores what each does; one it can't run, nothing. */
    @ParameterizedTest
    @ValueSource(booleans = { false, true })
    void severalMethodsMayRun(boolean apart) throws Exception {
        final String members = """
                static abstract class Setter { abstract void to(Conf c); }
                static class A extends Setter { void to(Conf c) { c.alg = "SHA-1"; } }
                static class B extends Setter { void to(Conf c) { c.alg = "MD5"; } }
                """;
        assertAlg(apart, List.of("MD5 in App$B.to", "SHA-1 in App$A.to"), members + """
                static void main(Setter s) { s.to(new Conf()); }
                """);
        assertAlg(apart, List.of("SHA-1 in App$A.to", "unseen: App$B.to"), members + """
                static void main() { new A().to(new Conf()); }
                """);
    }

    /** What's stored into an object that isn't known may be in each. */
    @ParameterizedTest
    @ValueSource(booleans = { false, true })
    void storedIntoAnObjectNotKnown(boolean apart) throws Exception {
        assertAlg(apart, List.of("SHA-256 in Conf.strong", "any: MD5 in Conf.weak"), """
                static void main() { Conf c = new Conf(); c.strong(); }
                static void other(java.util.List<Conf> l) { l.get(0).weak(); }
                """);
        assertAlg(apart, List.of("MD5 in Conf.weak", "any: MD5 in Conf.weak"), """
                static void main(java.util.List<Conf> l) { Conf c = l.isEmpty() ? new Conf() : l.get(0); c.weak(); }
                """);
    }

    /** Run through a method reference or a lambda, it's on an object that isn't known. */
    @ParameterizedTest
    @ValueSource(booleans = { false, true })
    void calledThroughAMethodReference(boolean apart) throws Exception {
        assertAlg(apart, List.of("SHA-256 in Conf.strong", "any: MD5 in Conf.weak", "unseen: Conf.weak"), """
                static void main() { Conf c = new Conf(); c.strong(); Runnable r = c::weak; r.run(); }
                """);
        assertAlg(apart, List.of("unseen: App.lambda$main$0"), """
                static void main() { Conf c = new Conf(); Runnable r = () -> c.weak(); r.run(); }
                """);
    }

    /** Nothing in the program calls it: a framework may, on any object. */
    @ParameterizedTest
    @ValueSource(booleans = { false, true })
    void notCalled(boolean apart) throws Exception {
        assertAlg(apart, List.of("SHA-256 in Conf.strong", "unseen: App.init"), """
                static void main() { Conf c = new Conf(); c.strong(); }
                static void init(Conf c) { c.weak(); }
                """);
    }

    /**
     * What never runs stores nothing, not even into an object that isn't known (D27); it's only said to be given by it (D28).
     */
    @ParameterizedTest
    @ValueSource(booleans = { false, true })
    void neverRuns(boolean apart) throws Exception {
        assertAlg(apart, List.of("SHA-256 in Conf.strong", "given by any: any: MD5 in Conf.weak"), """
                static void main() { Conf c = new Conf(); c.strong(); }
                static void unused(Conf c) { c.weak(); }
                static void unused(java.util.List<Conf> l) { l.get(0).weak(); }
                """);
    }

    /** An object made by what runs, given a name by what doesn't: its maker's caller chooses it, as asked of the callers. */
    @ParameterizedTest
    @ValueSource(booleans = { false, true })
    void nameGivenByWhatNeverRuns(boolean apart) throws Exception {
        assertAlg(apart, List.of("SHA-1 in App.main"), """
                static void main() { main("SHA-1"); }
                static void main(String name) { new Conf(name); }
                static void unused() { main("MD5"); }
                """);
    }

    /** An object made by what never runs holds what's stored into it there. */
    @ParameterizedTest
    @ValueSource(booleans = { false, true })
    void objectOfWhatNeverRuns(boolean apart) throws Exception {
        assertAlg(apart, List.of("given by any: MD5 in App.unused", "given by any: SHA-256 in Conf.strong"), """
                static void unused() { Conf c = new Conf(); c.strong(); c.set("MD5"); }
                """);
    }

    private void assertAlg(boolean apart, List<String> expected, String members) throws Exception {
        assertHeld(apart, "alg", expected, members);
    }

    private void assertHeld(boolean apart, String field, List<String> expected, String members) throws Exception {
        final String app = "package lib;\npublic class App {\n" + members + "}\n";
        final List<InputArtifact> inputs;
        if (apart) {
            final Path lib = TestJars.compile(tmp, "lib", Map.of("lib/Conf.java", CONF), null);
            inputs = List.of(InputArtifact.builder(APP, TestJars.compile(tmp, "app", Map.of("lib/App.java", app), lib))
                    .build(), InputArtifact.builder(LIB, lib).build());
        } else {
            inputs = List.of(InputArtifact.builder(APP,
                    TestJars.compile(tmp, "app", Map.of("lib/App.java", app, "lib/Conf.java", CONF), null)).build());
        }
        try (JarCache jars = new JarCache(); Program program = Programs.read(jars, inputs)) {
            final DemandCallIndex index = new DemandCallIndex(program, c -> false, (a, m) -> !m.contains(".unused("),
                    new LimitMeter(Limits.defaults()));
            final String key = "lib/Conf." + field;
            // the methods storing into the field, those calling them, and so on
            for (;;) {
                final Set<String> missing = index.storesAtCalls().open(key).missing();
                if (missing.isEmpty()) {
                    break;
                }
                for (String m : missing) {
                    for (String artifact : program.classes().artifacts(m.substring(0, m.indexOf('.')))) {
                        Asked.of(index, () -> index.closure(artifact, Set.of(m)));
                    }
                }
            }
            // what never runs isn't among them: asked for as a scan of its crypto calls does
            for (Program.Artifact a : program.artifacts()) {
                final Set<String> unused = new TreeSet<>();
                program.models(a.jar()).methods(Set.of("lib/App"), m -> {
                    if (m.startsWith("lib/App.unused(")) {
                        unused.add(m);
                    }
                });
                if (!unused.isEmpty()) {
                    Asked.of(index, () -> index.closure(a.path(), unused));
                }
            }
            int site = -1;
            for (Program.Artifact a : program.artifacts()) {
                final List<String> methods = new ArrayList<>();
                program.models(a.jar()).methods(Set.of("lib/App"), methods::add);
                for (String main : methods) {
                    if (main.startsWith("lib/App.main(") || !members.contains(" main(") && main.startsWith("lib/App.unused(")) {
                        for (MethodResult m : Asked.of(index, () -> index.closure(a.path(), Set.of(main))).methods()) {
                            for (CallSite call : m.calls()) {
                                if (m.method().equals(main) && call.name().equals("<init>")
                                        && call.owner().equals("lib/Conf")) {
                                    site = call.created();
                                }
                            }
                        }
                    }
                }
            }
            final TreeSet<String> held = new TreeSet<>();
            add(index, index.heap().held(site, key), "", held);
            add(index, index.heap().held(ProgramHeap.ANY_OBJECT, key), "any: ", held);
            addGiven(index, site, key, "", held);
            addGiven(index, ProgramHeap.ANY_OBJECT, key, "any: ", held);
            for (String m : index.storesAtCalls().open(key).unseen()) {
                // the others are methods of Conf the example doesn't call
                if (m.startsWith("lib/App") || held.stream().anyMatch(h -> h.endsWith("in " + shortName(m)))) {
                    held.add("unseen: " + shortName(m));
                }
            }
            assertEquals(expected, List.copyOf(held));
        }
    }

    /** Adds the constants an object is given that it doesn't hold, as only code that never runs gives them. */
    private static void addGiven(DemandCallIndex index, int object, String field, String prefix, Set<String> held) {
        index.heap().given(object, field).forEach((by, v) -> {
            for (Object c : v.consts()) {
                final String at = prefix + c + " in " + shortName(index.methodOf(by.at()));
                if (!held.contains(at)) {
                    held.add("given by any: " + at);
                }
            }
        });
    }

    private static void add(DemandCallIndex index, Map<Integer, AVal> stored, String prefix, Set<String> held) {
        stored.forEach((at, v) -> {
            for (Object c : v.consts()) {
                held.add(prefix + c + " in " + shortName(index.methodOf(at)));
            }
            if (v.hasCreated()) {
                held.add(prefix + "object");
            }
        });
    }

    private static String shortName(String method) {
        return method.substring(method.lastIndexOf('/', method.indexOf('(')) + 1, method.indexOf('('));
    }
}
