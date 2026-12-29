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
    void calledByTheJdk() {
        final Calls calls = new Calls(classes());
        assertTrue(calls.jdkMayCall("A.run()V"));
        assertFalse(calls.jdkMayCall("A.m()V"));
        assertTrue(Calls.jdkMembers(classes().view(List.of("g/app/1")), "B").contains("run()V"));
    }
}
