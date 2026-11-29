package io.github.aloubyansky.cryptid.analysis;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import io.github.aloubyansky.cryptid.bytecode.JarCache;
import io.github.aloubyansky.cryptid.bytecode.ProviderRegistrations;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import org.jboss.logging.Logger;

/**
 * Providers' registrations kept in the cache directory, by the content of the JAR they're read
 * from and the build of the tool: reading them interprets the whole JAR, several seconds for
 * Bouncy Castle's, and they depend on nothing else, so any analysis with the same JAR reuses them.
 */
final class RegistrationsCache {

    private static final Logger log = Logger.getLogger(RegistrationsCache.class);

    /** The format version; files of another version aren't read. */
    static final int FORMAT = 1;

    private static final ObjectMapper JSON = new ObjectMapper()
            .configure(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS, true)
            .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, true);

    /** The file's content. */
    record Doc(int format, ProviderRegistrations.Registrations registrations) {}

    private final Path dir;
    private final JarCache jarCache;

    /**
     * A cache in a directory.
     *
     * @param dir the directory, created when first written to
     * @param jarCache the JAR cache, for reading JARs not cached yet
     */
    RegistrationsCache(Path dir, JarCache jarCache) {
        this.dir = dir;
        this.jarCache = jarCache;
    }

    /**
     * A JAR's registrations, from the cache or read and kept there.
     *
     * @param jar the JAR
     * @return its registrations
     */
    ProviderRegistrations.Registrations read(Path jar) {
        final Path file = dir.resolve(CacheKey.of(CacheKey.build(), List.of(digest(jar))) + ".json");
        if (Files.isRegularFile(file)) {
            try {
                final Doc doc = JSON.readValue(file.toFile(), Doc.class);
                if (doc.format() == FORMAT) {
                    return doc.registrations();
                }
            } catch (IOException e) {
                log.debugf("Can't read %s, reading %s again: %s", file, jar, e.getMessage());
            }
        }
        final ProviderRegistrations.Registrations r = ProviderRegistrations.read(jar, jarCache);
        try {
            Files.createDirectories(dir);
            // atomically: a file there always holds complete registrations
            final Path tmp = Files.createTempFile(dir, file.getFileName().toString(), ".tmp");
            JSON.writeValue(tmp.toFile(), new Doc(FORMAT, r));
            Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException e) {
            log.debugf("Can't keep the registrations of %s in %s: %s", jar, file, e.getMessage());
        }
        return r;
    }

    /** A SHA-256 of a file's content, in hexadecimal. */
    static String digest(Path file) {
        try {
            final MessageDigest sha = MessageDigest.getInstance("SHA-256");
            try (InputStream in = new DigestInputStream(Files.newInputStream(file), sha)) {
                in.transferTo(OutputStream.nullOutputStream());
            }
            return HexFormat.of().formatHex(sha.digest());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
