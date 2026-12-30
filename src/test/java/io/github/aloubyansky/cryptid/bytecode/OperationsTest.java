package io.github.aloubyansky.cryptid.bytecode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;

import io.smallrye.classfile.Opcode;

/** What operations give for constants, and what they keep of values that aren't. */
class OperationsTest {

    private static final AVal[] NONE = {};
    private static final AVal ONE_OR_OTHER = AVal.constants(Set.of("RSA", "EC"));

    @Test
    void concatenatesConstants() {
        final AVal v = concatenated("\u0001with\u0002", AVal.constant("SHA256"));
        assertEquals(Set.of("SHA256withRSA"), v.exactConsts());
    }

    @Test
    void concatenationKeepsTheParametersItDependsOn() {
        final AVal v = concatenated("SHA-\u0001", AVal.param(2));
        assertNull(v.exactConsts());
        assertEquals(1L << 2, v.dependsOn());
    }

    @Test
    void concatenationOfAlternativesIsNotKnown() {
        assertTrue(concatenated("\u0001", ONE_OR_OTHER).consts().isEmpty());
    }

    private static AVal concatenated(String recipe, AVal... operands) {
        return Operations.concatenation(recipe, List.of("RSA"), operands, "A.m()V", 7);
    }

    @Test
    void foldsTextOfOneConstantOnly() {
        assertEquals(Set.of("MD5"), Operations.stringMethod("trim", AVal.constant(" MD5 "), NONE).exactConsts());
        assertEquals(Set.of("SHA-1"), Operations.stringMethod("toUpperCase", AVal.constant("sha-1"), NONE).exactConsts());
        assertEquals(Set.of("256"),
                Operations.stringMethod("valueOf", AVal.UNKNOWN, new AVal[] { AVal.constant(256) }).exactConsts());
        assertNull(Operations.stringMethod("trim", ONE_OR_OTHER, NONE));
        assertNull(Operations.stringMethod("concat", AVal.constant("SHA"), new AVal[] { AVal.constant("1") }));
    }

    @Test
    void testsText() {
        final AVal[] md5 = { AVal.constant("md5") };
        assertEquals(Set.of(0), Operations.stringTest("equals", AVal.constant("MD5"), md5).exactConsts());
        assertEquals(Set.of(1), Operations.stringTest("equalsIgnoreCase", AVal.constant("MD5"), md5).exactConsts());
        assertEquals(Set.of("MD5".hashCode()), Operations.stringTest("hashCode", AVal.constant("MD5"), NONE).exactConsts());
        assertNull(Operations.stringTest("equals", ONE_OR_OTHER, md5));
    }

    @Test
    void decidesBranchesOnConstants() {
        assertEquals(true, Operations.taken(Opcode.IF_ICMPLT, AVal.constant(128), AVal.constant(256)));
        assertEquals(false, Operations.taken(Opcode.IFNE, AVal.UNKNOWN, AVal.constant(0)));
        assertEquals(true, Operations.taken(Opcode.IFNONNULL, AVal.UNKNOWN, AVal.constant("RSA")));
        assertNull(Operations.taken(Opcode.IFEQ, AVal.UNKNOWN, AVal.param(0)));
        assertNull(Operations.taken(Opcode.GOTO, AVal.UNKNOWN, AVal.UNKNOWN));
    }

    @Test
    void namesClasses() {
        assertEquals("org.acme.Ciphers$Blowfish", Operations.className("Lorg/acme/Ciphers$Blowfish;", "getName"));
        assertEquals("Blowfish", Operations.className("Lorg/acme/Ciphers$Blowfish;", "getSimpleName"));
        assertNull(Operations.className("Lorg/acme/Ciphers$1;", "getSimpleName"));
        assertNull(Operations.className("Lorg/acme/Ciphers;", "getPackageName"));
    }
}
