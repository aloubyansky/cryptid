package io.github.aloubyansky.cryptid.bytecode;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import javax.tools.ToolProvider;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * An analyzer kept for questions from several artifacts, whose order depends on threads, gives
 * the same answers in any order.
 */
class QuestionOrderTest {

    private static final String STRING = "()Ljava/lang/String;";
    /** Methods of the class below, each a question. */
    private static final List<String> METHODS = List.of("app/App.caller" + STRING, "app/App.middle" + STRING,
            "app/App.callee" + STRING, "app/App.field" + STRING, "app/App.even(I)Ljava/lang/String;",
            "app/App.odd(I)Ljava/lang/String;");

    @TempDir
    static Path tmp;

    @BeforeAll
    static void compile() throws Exception {
        final Path src = tmp.resolve("App.java");
        // callers before what they call, and a field's reader before its writer
        Files.writeString(src, """
                package app;
                final class App {
                    private static String name;
                    static String caller() { return middle(); }
                    static String middle() { return callee(); }
                    static String callee() { return "AES"; }
                    static String field() { return name; }
                    static void init() { name = caller(); }
                    static String even(int n) { return n == 0 ? caller() : odd(n - 1); }
                    static String odd(int n) { return n == 0 ? "DES" : even(n - 1); }
                }
                """);
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-g", "-d", tmp.toString(), src.toString()));
    }

    /** What each method returns, asked about one at a time. */
    private static Map<String, AVal.Passed> answers(List<String> order) throws Exception {
        final Analyzer analyzer = new Analyzer();
        analyzer.addClasses(tmp);
        final Map<String, AVal.Passed> result = new TreeMap<>();
        for (String method : order) {
            analyzer.analyze(analyzer.closure(List.of(method)));
            // later questions don't change earlier answers
            result.forEach((m, known) -> assertEquals(known, analyzer.returnSummary(m), () -> m + " after " + method));
            result.put(method, analyzer.returnSummary(method));
        }
        return result;
    }

    @Test
    void answersDontDependOnTheOrderOfQuestions() throws Exception {
        final Map<String, AVal.Passed> expected = answers(METHODS);
        for (List<String> order : permutations(METHODS)) {
            assertEquals(expected, answers(order), order::toString);
        }
    }

    /** A method read before it was interpreted leaves no trace: neither a cause nor an open value. */
    @Test
    void callersOfMethodsDeclaredLaterGetTheirValues() throws Exception {
        final Map<String, AVal.Passed> answers = answers(METHODS);
        for (String method : METHODS.subList(0, 4)) {
            final AVal.Passed returned = answers.get(method);
            assertEquals(Set.of("AES"), returned.consts(), method);
            assertEquals(AVal.Completeness.EXACT, returned.completeness(), method);
            assertEquals(Set.of(), returned.causes(), method);
        }
    }

    private static List<List<String>> permutations(List<String> of) {
        if (of.isEmpty()) {
            return List.of(List.of());
        }
        final List<List<String>> result = new ArrayList<>();
        for (int i = 0; i < of.size(); i++) {
            final List<String> rest = new ArrayList<>(of);
            final String first = rest.remove(i);
            for (List<String> p : permutations(rest)) {
                final List<String> all = new ArrayList<>(of.size());
                all.add(first);
                all.addAll(p);
                result.add(all);
            }
        }
        return result;
    }
}
