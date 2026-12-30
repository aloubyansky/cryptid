package io.github.aloubyansky.cryptid.program;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

class CallsTest {

    private static final String OBJECT = "java/lang/Object";

    private static Hierarchy classes() {
        final Hierarchy h = new Hierarchy(List.of("g/app/1"));
        h.add("g/app/1", Map.of(
                "I", new ClassInfo(OBJECT, List.of(), Set.of("m()V")),
                "A", new ClassInfo(OBJECT, List.of("I", "java/lang/Runnable"), Set.of("m()V", "run()V", "s()V", "<init>()V"),
                        Set.of("s()V")),
                "B", new ClassInfo("A", List.of(), Set.of("<init>()V"))));
        return h;
    }

    @Test
    void namedThroughSupertypes() {
        final Calls calls = new Calls(classes());
        assertEquals(List.of("A.m()V", "I.m()V"), calls.named("A.m()V"));
        assertEquals(List.of("B.<init>()V"), calls.named("B.<init>()V"), "a constructor runs by its own name only");
        assertEquals("A.m()V", calls.declared("B.m()V"));
    }

    @Test
    void runsByTheObjectsClass() {
        final Hierarchy.View view = classes().view(List.of("g/app/1"));
        assertEquals("A.m()V", Calls.runOn(view, "B", "m()V"));
        assertNull(Calls.runOn(view, "B", "x()V"));
        assertTrue(Calls.runsNamed(view, "A.s()V"));
        assertFalse(Calls.runsNamed(view, "A.m()V"));
    }

    @Test
    void runsOnlyOneMethodWhateverTheObject() {
        final Hierarchy h = new Hierarchy(List.of("g/lib/1", "g/app/1"));
        final Set<String> declared = Set.of("<init>()V", "one()I", "two()I", "none()I");
        h.add("g/lib/1", Map.of(
                "I", new ClassInfo(OBJECT, List.of(), Set.of("one()I"), Set.of(), false),
                "Base", new ClassInfo(OBJECT, List.of("I"), declared, Set.of(), false)));
        h.add("g/app/1", Map.of(
                "A", new ClassInfo("Base", List.of(), Set.of("<init>()V", "one()I", "two()I")),
                "B", new ClassInfo("A", List.of(), Set.of("<init>()V", "two()I")),
                "J", new ClassInfo("java/util/ArrayList", List.of(), Set.of("<init>()V"))));
        final Calls calls = new Calls(h);
        assertEquals("A.one()I", calls.only("Base.one()I"), "implemented in another JAR, and inherited there");
        assertNull(calls.only("Base.two()I"), "overridden");
        assertEquals("B.two()I", calls.only("B.two()I"));
        assertNull(calls.only("I.one()I"), "a lambda may implement it");
        assertNull(calls.only("J.size()I"), "the JDK's");
    }

    @Test
    void runsADefaultMethod() {
        final Hierarchy h = new Hierarchy();
        h.add("g/app/1", Map.of(
                "I", new ClassInfo(OBJECT, List.of(), Set.of("m()V", "run()V")),
                "J", new ClassInfo(OBJECT, List.of("I"), Set.of("m()V")),
                "A", new ClassInfo(OBJECT, List.of("I", "J"), Set.of("<init>()V")),
                "T", new ClassInfo("java/util/TimerTask", List.of("I"), Set.of("<init>()V")),
                "U", new ClassInfo("lib/NotRead", List.of("I"), Set.of("<init>()V"))));
        final Hierarchy.View view = h.view(List.of("g/app/1"));
        assertEquals("J.m()V", Calls.runOn(view, "A", "m()V"), "the most specific one");
        assertEquals("I.m()V", Calls.runOn(view, "T", "m()V"));
        assertNull(Calls.runOn(view, "T", "run()V"), "its JDK superclass has it");
        assertNull(Calls.runOn(view, "U", "m()V"), "its superclass isn't known");
        final Calls calls = new Calls(h);
        assertTrue(calls.mayRun(null, "I.m()V"));
        assertTrue(calls.mayRun(Set.of("A", "T"), "I.m()V"));
        assertFalse(calls.mayRun(Set.of("A"), "I.m()V"));
    }

    @Test
    void calledThroughASubclassInterface() {
        final Hierarchy h = new Hierarchy();
        h.add("g/app/1", Map.of(
                "I", new ClassInfo(OBJECT, List.of(), Set.of("m()V", "o()V")),
                "J", new ClassInfo(OBJECT, List.of("I"), Set.of()),
                "A", new ClassInfo(OBJECT, List.of(), Set.of("m()V", "o()V", "run()V", "x()V")),
                "B", new ClassInfo("A", List.of("J", "java/lang/Runnable"), Set.of("o()V"))));
        final Calls calls = new Calls(h);
        assertEquals(List.of("A.m()V", "I.m()V"), calls.named("A.m()V"));
        assertEquals(List.of("A.o()V"), calls.named("A.o()V"), "the subclass has its own");
        assertTrue(calls.jdkMayCall("A.run()V"));
        assertFalse(calls.jdkMayCall("A.x()V"));
    }

    @Test
    void calledByTheJdk() {
        final Calls calls = new Calls(classes());
        assertTrue(calls.jdkMayCall("A.run()V"));
        assertFalse(calls.jdkMayCall("A.m()V"));
        assertTrue(Calls.jdkMembers(classes().view(List.of("g/app/1")), "B").contains("run()V"));
    }
}
