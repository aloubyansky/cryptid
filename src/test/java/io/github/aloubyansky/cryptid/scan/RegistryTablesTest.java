package io.github.aloubyansky.cryptid.scan;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;

import org.junit.jupiter.api.Test;

/** The translators' name format for registered names. */
class RegistryTablesTest {

    private static final List<String> SIZED = List.of("AES", "AESWrap");

    @Test
    void keySizeFollowsTheAlgorithmItIsListedFor() {
        assertEquals("AES_128/CBC/ISO10126Padding", RegistryTables.format("AES/CBC/ISO10126Padding", "128", SIZED));
        assertEquals("AESWrap_256", RegistryTables.format("AESWrap", "256", SIZED));
        // other algorithms keep their registered name, as do names without a key size
        assertEquals("Camellia/CBC/ISO10126Padding", RegistryTables.format("Camellia/CBC/ISO10126Padding", "128", SIZED));
        assertEquals("RSA/ECB/OAEPPadding", RegistryTables.format("RSA/ECB/OAEPPadding", "0", SIZED));
        assertEquals("AES/GCM/NoPadding", RegistryTables.format("AES/GCM/NoPadding", null, SIZED));
    }
}
