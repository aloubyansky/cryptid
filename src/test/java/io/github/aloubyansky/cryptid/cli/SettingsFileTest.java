package io.github.aloubyansky.cryptid.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.aloubyansky.cryptid.Limit;
import io.github.aloubyansky.cryptid.Limits;

class SettingsFileTest {

    @TempDir
    Path dir;

    @Test
    void setsLimitsByName() throws Exception {
        final Limits limits = read("limits:\n  calls-up: 5\n  constants-per-value: 64\n");
        assertEquals(Limits.defaults().with(Limit.CALLS_UP, 5).with(Limit.CONSTANTS_PER_VALUE, 64), limits);
        assertEquals(Limit.CALLS_DOWN.defaultValue(), limits.of(Limit.CALLS_DOWN));
    }

    @Test
    void withoutLimitsHasTheDefaults() throws Exception {
        assertEquals(Limits.defaults(), read("limits:\n"));
        assertEquals(Limits.defaults(), read("{}\n"));
        assertEquals(Limits.defaults(), read(""));
        assertEquals(Limits.defaults(), read("# none yet\n"));
    }

    @Test
    void saysWhatIsWrong() {
        // an unknown name lists the known ones
        assertTrue(error("limits: {calls-upp: 5}").contains("calls-up, calls-down"), error("limits: {calls-upp: 5}"));
        assertTrue(error("limits: {calls-up: 0}").contains("at least 1"));
        assertTrue(error("limits: {calls-up: }").contains("no value"));
        error("limits: {calls-up: many}");
        error("limits: {calls-up: 2.5}");
        error("limit: {calls-up: 5}");
    }

    private Limits read(String yaml) throws IOException {
        return SettingsFile.limits(Files.writeString(dir.resolve("cryptid.yaml"), yaml));
    }

    private String error(String yaml) {
        return assertThrows(IOException.class, () -> read(yaml)).getMessage();
    }
}
