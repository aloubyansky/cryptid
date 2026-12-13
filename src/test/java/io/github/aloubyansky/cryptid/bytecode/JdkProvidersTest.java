package io.github.aloubyansky.cryptid.bytecode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class JdkProvidersTest {

    @Test
    void describesAJdkByItsReleaseFile(@TempDir Path home) throws Exception {
        Files.writeString(home.resolve("release"), """
                IMPLEMENTOR="Eclipse Adoptium"
                JAVA_RUNTIME_VERSION="21.0.5+11-LTS"
                JAVA_VERSION="21.0.5"
                """);
        assertEquals("Eclipse Adoptium 21.0.5+11-LTS", JdkProviders.describe(home));
    }

    @Test
    void withoutAVendorOrRuntimeVersion(@TempDir Path home) throws Exception {
        Files.writeString(home.resolve("release"), "JAVA_VERSION=\"17.0.1\"\n");
        assertEquals("17.0.1", JdkProviders.describe(home));
    }

    @Test
    void theRunningJdk() {
        assertFalse(JdkProviders.describe(null).isBlank());
    }
}
