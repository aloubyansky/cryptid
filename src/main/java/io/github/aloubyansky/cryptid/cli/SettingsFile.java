package io.github.aloubyansky.cryptid.cli;

import java.io.IOException;
import java.nio.file.Path;
import java.util.Map;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.dataformat.yaml.YAMLMapper;

import io.github.aloubyansky.cryptid.Limits;

/**
 * Reads the settings {@code --settings} supplies for a program, a YAML file such as
 *
 * <pre>
 * limits:
 *   constants-per-value: 64
 *   inputs-per-method: 32
 * </pre>
 *
 * with the analysis's limits by their names, those left out having their defaults.
 */
final class SettingsFile {

    private static final YAMLMapper YAML = (YAMLMapper) new YAMLMapper()
            .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, true)
            .configure(DeserializationFeature.ACCEPT_FLOAT_AS_INT, false);

    /** The file's content. */
    record Settings(Map<String, Integer> limits) {
    }

    private SettingsFile() {
    }

    /**
     * Reads the limits of a file.
     *
     * @param file the file
     * @return the limits
     * @throws IOException if the file can't be read, or names a limit there isn't or an invalid value
     */
    static Limits limits(Path file) throws IOException {
        final JsonNode content = YAML.readTree(file.toFile());
        // nothing, or only comments
        final Settings settings = content.isMissingNode() || content.isNull() ? null
                : YAML.treeToValue(content, Settings.class);
        if (settings == null || settings.limits() == null) {
            return Limits.defaults();
        }
        try {
            return Limits.defaults().with(settings.limits());
        } catch (IllegalArgumentException e) {
            throw new IOException(file + ": " + e.getMessage(), e);
        }
    }
}
