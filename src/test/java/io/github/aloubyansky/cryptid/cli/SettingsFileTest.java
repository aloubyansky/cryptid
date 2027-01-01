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
        final Limits limits = read("limits:\n  calls-down: 5\n  constants-per-value: 64\n");
        assertEquals(Limits.defaults().with(Limit.CALLS_DOWN, 5).with(Limit.CONSTANTS_PER_VALUE, 64), limits);
        assertEquals(Limit.INPUTS_PER_METHOD.defaultValue(), limits.of(Limit.INPUTS_PER_METHOD));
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
        assertTrue(error("limits: {calls-downn: 5}").contains("inputs-per-method, calls-down"),
                error("limits: {calls-downn: 5}"));
        assertTrue(error("limits: {calls-down: 0}").contains("at least 1"));
        assertTrue(error("limits: {calls-down: }").contains("no value"));
        error("limits: {calls-down: many}");
        error("limits: {calls-down: 2.5}");
        error("limit: {calls-down: 5}");
    }

    private Limits read(String yaml) throws IOException {
        return SettingsFile.limits(Files.writeString(dir.resolve("cryptid.yaml"), yaml));
    }

    private String error(String yaml) {
        return assertThrows(IOException.class, () -> read(yaml)).getMessage();
    }
}
