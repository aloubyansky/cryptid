package io.github.aloubyansky.cryptid.bytecode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;

import io.github.aloubyansky.cryptid.bytecode.AVal.Completeness;

/**
 * Abstract values: their sets iterate in a fixed order, whatever the order they were merged in,
 * since detection feeds constants to rules in that order, so it decides the CBOM's content when a
 * parameter has several possible values; every limit marks the value; and what leaves an analysis
 * carries none of its objects.
 */
class AValTest {

    /**
     * Causes are ordered by kind, detail, method (none first), line, then what they were lost
     * through (none first), place by place, a set ahead of a longer one it starts: the order the
     * CBOM lists them in and keeps the first 8 by.
     */
    @Test
    void causesOrderByKindDetailMethodLineThenVia() {
        final AVal.Unknown inner = AVal.Unknown.of(AVal.Cause.CALL, "x/Y.z", "x/Y.a()V", 3);
        final AVal.Unknown inner2 = AVal.Unknown.of(AVal.Cause.CALL, "x/Y.z", "x/Y.a()V", 4);
        final List<AVal.Unknown> expected = List.of(
                AVal.Unknown.of(AVal.Cause.CALL, "a/B.c", null, -1),
                AVal.Unknown.of(AVal.Cause.CALL, "a/B.c", "a/A.m()V", 1),
                AVal.Unknown.of(AVal.Cause.CALL, "a/B.c", "a/A.m()V", 2),
                AVal.Unknown.of(AVal.Cause.CALL, "a/B.c", "a/A.m()V", 2, Set.of(inner)),
                AVal.Unknown.of(AVal.Cause.CALL, "a/B.c", "a/A.m()V", 2, Set.of(inner, inner2)),
                AVal.Unknown.of(AVal.Cause.CALL, "a/B.c", "a/A.m()V", 2, Set.of(inner2)),
                AVal.Unknown.of(AVal.Cause.CALL, "a/B.c", "a/A.n()V", 1),
                AVal.Unknown.of(AVal.Cause.CALL, "a/B.d", null, -1),
                AVal.Unknown.of(AVal.Cause.FIELD, "a/B.c", null, -1));
        for (int i = 0; i < expected.size(); i++) {
            for (int j = 0; j < expected.size(); j++) {
                assertEquals(Integer.signum(Integer.compare(i, j)), Integer.signum(expected.get(i).compareTo(expected.get(j))),
                        expected.get(i) + " vs " + expected.get(j));
            }
        }
    }

    @Test
    void causesAreBoundedInFixedOrderAndMakeValuesOpen() {
        final List<AVal> values = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            values.add(AVal.unknown(AVal.Unknown.of(AVal.Cause.CALL, "m" + i, "a.b()V", i)));
        }
        AVal forward = AVal.constant("AES");
        for (AVal v : values) {
            forward = forward.merge(v);
        }
        AVal backward = AVal.constant("AES");
        for (int i = values.size() - 1; i >= 0; i--) {
            backward = backward.merge(values.get(i));
        }
        assertEquals(forward.causes(), backward.causes());
        assertEquals(AVal.MAX_CAUSES + 1, forward.causes().size());
        assertTrue(forward.causes().contains(AVal.TOO_MANY_CAUSES));
        assertEquals(Set.of("AES"), forward.consts());
        assertEquals(Completeness.OPEN, forward.completeness());
        // the first in their order are kept: a later cause can displace a kept one, one after them adds nothing
        assertSame(forward, forward.merge(AVal.unknown(AVal.Unknown.of(AVal.Cause.LIMIT, "x", "a.b()V", 1))));
        // equal causes are one instance; a value with causes is open
        assertSame(AVal.Unknown.of(AVal.Cause.FIELD, "f", "a.b()V", 3), AVal.Unknown.of(AVal.Cause.FIELD, "f", "a.b()V", 3));
        assertEquals(Completeness.OPEN, new AVal(Set.of("AES"), Completeness.EXACT, 0, Set.of(), Set.of(), 0,
                Set.of(AVal.Unknown.of(AVal.Cause.CALL, "m", "a.b()V", 0))).completeness());
        // causes leave the analysis with the value
        assertEquals(forward.causes(), forward.passed().causes());
        assertEquals(forward.causes(), AVal.of(forward.passed()).causes());
    }

    @Test
    void openIsHavingACause() {
        assertThrows(IllegalArgumentException.class, () -> new AVal(Set.of("AES"), Completeness.OPEN, 0, Set.of(), Set.of()));
        assertEquals(Set.of(AVal.Unknown.of(AVal.Cause.OBJECT, "this", null, -1)), AVal.SELF.causes());
    }

    @Test
    void tooManyConstantsSaySo() {
        AVal v = AVal.NONE;
        for (int i = 0; i <= AVal.MAX_CONSTS; i++) {
            v = v.merge(AVal.constant("c" + i));
        }
        assertEquals(Completeness.TOO_MANY, v.completeness());
        assertEquals(Set.of(AVal.TOO_MANY_CONSTANTS), v.causes());
    }

    @Test
    void constantsIterateInFixedOrder() {
        final AVal a = AVal.constant(2048).merge(AVal.constant(-1)).merge(AVal.constant(256));
        final AVal b = AVal.constant(256).merge(AVal.constant(2048)).merge(AVal.constant(-1));
        assertEquals(List.of(-1, 256, 2048), new ArrayList<>(a.consts()));
        assertEquals(new ArrayList<>(a.consts()), new ArrayList<>(b.consts()));
        assertEquals(a, b);
    }

    @Test
    void mixedConstantsOrderByTypeThenValue() {
        final AVal v = AVal.constant("SHA-256").merge(AVal.constant(128)).merge(AVal.constant("AES"))
                .merge(AVal.constant(64L));
        assertEquals(List.of(128, 64L, "AES", "SHA-256"), new ArrayList<>(v.consts()));
    }

    @Test
    void objectsIterateInAscendingOrder() {
        final AVal.Unknown object = AVal.Unknown.of(AVal.Cause.OBJECT, "new a/B", "a.b()V", 1);
        final AVal v = AVal.allocated(42, object).merge(AVal.result(7, Set.of(object))).merge(AVal.allocated(19, object))
                .merge(AVal.SELF);
        assertEquals(List.of(AVal.RECEIVER, new AVal.Result(7), new AVal.Alloc(19), new AVal.Alloc(42)),
                new ArrayList<>(v.objects()));
        assertEquals(List.of(7, 19, 42), new ArrayList<>(v.createdSites()));
        assertTrue(v.mayBeThis());
        assertTrue(v.createdAt(19));
        assertFalse(v.createdAt(20));
    }

    @Test
    void setsAreOrderedWhateverTheyAreBuiltFrom() {
        assertEquals(List.of("A", "B", "C"), new ArrayList<>(AVal.constants(Set.<Object> of("C", "A", "B")).consts()));
        final AVal v = new AVal(Set.of("C", "A", "B"), Completeness.EXACT, 0,
                Set.of(new AVal.StoredParam("b.m()V", 0), new AVal.StoredParam("a.m()V", 1)), Set.of());
        assertEquals(List.of("A", "B", "C"), new ArrayList<>(v.consts()));
        assertEquals(List.of("a.m()V", "b.m()V"), v.stored().stream().map(AVal.StoredParam::method).toList());
    }

    @Test
    void mergingNothingNewKeepsTheValue() {
        final AVal v = AVal.constant("AES").merge(AVal.constant("DES"));
        assertSame(v, v.merge(AVal.constant("AES")));
    }

    /** A constant is all a value is; a path where it's something unknown makes it open. */
    @Test
    void completeness() {
        assertEquals(Completeness.EXACT, AVal.constant("AES").completeness());
        assertEquals(Completeness.EXACT, AVal.param(0).completeness());
        final AVal open = AVal.constant("AES").merge(AVal.UNKNOWN);
        assertEquals(Completeness.OPEN, open.completeness());
        assertEquals(Set.of("AES"), open.consts());
        // a parameter beyond those tracked
        assertEquals(Completeness.OPEN, AVal.param(AVal.MAX_PARAMS).completeness());
        AVal many = AVal.constant(0);
        for (int i = 1; i <= AVal.MAX_CONSTS; i++) {
            many = many.merge(AVal.constant(i));
        }
        assertEquals(Completeness.TOO_MANY, many.completeness());
        assertTrue(many.anyConst());
        assertTrue(many.consts().isEmpty());
    }

    /** Stored parameters past the limit are left out, and the value says so. */
    @Test
    void storedParametersPastTheLimitOpenTheValue() {
        AVal v = AVal.param(0);
        for (int i = 0; i < AVal.MAX_STORED; i++) {
            v = v.merge(new AVal(Set.of(), Completeness.EXACT, 0,
                    Set.of(new AVal.StoredParam("m" + (char) ('a' + i) + "()V", 0)), Set.of()));
        }
        assertEquals(AVal.MAX_STORED, v.stored().size());
        assertEquals(Completeness.EXACT, v.completeness());
        v = v.merge(new AVal(Set.of(), Completeness.EXACT, 0, Set.of(new AVal.StoredParam("z()V", 0)), Set.of()));
        assertEquals(AVal.MAX_STORED, v.stored().size());
        assertEquals(Completeness.OPEN, v.completeness());
    }

    /**
     * A value where its objects aren't followed: none, and stored parameters read on them as any
     * object's. One that leaves its analysis may keep the objects those were read on, which are the
     * same in the whole program, but no key pending there.
     */
    @Test
    void passedCarriesNothingOfOneAnalysis() {
        final AVal.StoredParam onObject = new AVal.StoredParam("a.<init>(Ljava/lang/String;)V", 0, List.of(new AVal.Alloc(5)));
        final AVal.StoredParam onThis = new AVal.StoredParam("a.<init>(Ljava/lang/String;)V", 0, List.of(AVal.RECEIVER));
        final AVal v = new AVal(Set.of("AES"), Completeness.EXACT, 2, Set.of(onObject), Set.of(new AVal.Alloc(3)));
        final AVal.Passed p = v.passed();
        assertEquals(Set.of("AES"), p.consts());
        assertEquals(2, p.params());
        assertEquals(Set.of(new AVal.StoredParam("a.<init>(Ljava/lang/String;)V", 0)), p.stored());
        assertEquals(Set.of(onThis), new AVal(Set.of(), Completeness.EXACT, 0, Set.of(onThis), Set.of()).passed().stored());
        assertEquals(Set.of(onObject),
                new AVal.Passed(Set.of(), Completeness.EXACT, 0, Set.of(onObject), 0, Set.of()).stored());
        final AVal.StoredParam byKey = new AVal.StoredParam("a.<init>(Ljava/lang/String;)V", 0,
                List.of(new AVal.PendingKey(-2)));
        assertThrows(IllegalArgumentException.class,
                () -> new AVal.Passed(Set.of(), Completeness.EXACT, 0, Set.of(byKey), 0, Set.of()));
    }

    /** What's stored is read by other methods: parameters say whose they are, the receiver goes. */
    @Test
    void storedValueLeavesTheMethodsTerms() {
        final AVal created = AVal.allocated(7, AVal.Unknown.of(AVal.Cause.OBJECT, "new a", "a.m()V", 1));
        assertSame(created, created.storedBy("a.m()V", false));
        final AVal stored = AVal.param(1).merge(AVal.SELF).merge(created).storedBy("a.set(II)V", false);
        assertEquals(0, stored.params());
        assertEquals(Set.of(new AVal.StoredParam("a.set(II)V", 1)), stored.stored());
        assertFalse(stored.mayBeThis());
        assertEquals(created.objects(), stored.objects());
    }

    /** Any object is said, not left to an empty list. */
    @Test
    void anyObjectIsExplicit() {
        assertTrue(new AVal.StoredParam("m()V", 0).anyObject());
        assertFalse(new AVal.StoredParam("m()V", 0, List.of(AVal.RECEIVER)).anyObject());
        assertThrows(IllegalArgumentException.class, () -> new AVal.StoredParam("m()V", 0, List.of()));
        assertThrows(IllegalArgumentException.class,
                () -> new AVal.StoredParam("m()V", 0, List.of(AVal.ANY_OBJECT, AVal.RECEIVER)));
    }
}
