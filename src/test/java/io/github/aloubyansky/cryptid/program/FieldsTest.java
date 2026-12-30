package io.github.aloubyansky.cryptid.program;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

class FieldsTest {

    private static final String OBJECT = "java/lang/Object";

    private final Map<String, ClassInfo> classes = Map.of(
            "a/Base", new ClassInfo(OBJECT, List.of("a/Names"), Set.of()),
            "a/Sub", new ClassInfo("a/Base", List.of("a/More"), Set.of()),
            "a/Names", new ClassInfo(OBJECT, List.of(), Set.of()),
            "a/More", new ClassInfo(OBJECT, List.of("a/Names"), Set.of()),
            "a/Stream", new ClassInfo("java/io/FilterInputStream", List.of(), Set.of()));

    private String declaring(String named, String... declared) {
        return new Fields(classes::get, Set.of(declared)::contains).declaring(named);
    }

    @Test
    void inheritedFieldIsTheSuperclasses() {
        assertEquals("a/Base.alg", declaring("a/Sub.alg", "a/Base.alg"));
    }

    @Test
    void fieldHidingAnInheritedOneIsItsOwn() {
        assertEquals("a/Sub.alg", declaring("a/Sub.alg", "a/Base.alg", "a/Sub.alg"));
    }

    @Test
    void interfacesComeBeforeTheSuperclass() {
        assertEquals("a/Names.ALG", declaring("a/Sub.ALG", "a/Base.ALG", "a/Names.ALG"));
    }

    /** What isn't declared by a known class keeps the name it has in the code. */
    @Test
    void fieldOfAJdkClassKeepsItsName() {
        assertEquals("a/Stream.in", declaring("a/Stream.in", "a/Base.alg"));
        assertEquals("b/Unknown.alg", declaring("b/Unknown.alg", "a/Base.alg"));
    }
}
