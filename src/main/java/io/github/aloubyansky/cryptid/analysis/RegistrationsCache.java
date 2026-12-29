package io.github.aloubyansky.cryptid.analysis;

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
import java.util.function.Function;

import org.jboss.logging.Logger;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;

import io.github.aloubyansky.cryptid.jca.JdkProviders;
import io.github.aloubyansky.cryptid.jca.ProviderRegistrations;
import io.github.aloubyansky.cryptid.program.JarModels;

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
    record Doc(int format, ProviderRegistrations.Registrations registrations) {
    }

    private final Path dir;
    private final Function<Path, JarModels> classes;

    /**
     * A cache in a directory.
     *
     * @param dir the directory, created when first written to
     * @param classes gives the classes of a JAR, for reading those not cached yet
     */
    RegistrationsCache(Path dir, Function<Path, JarModels> classes) {
        this.dir = dir;
        this.classes = classes;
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
        final ProviderRegistrations.Registrations r = ProviderRegistrations.read(classes.apply(jar));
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

    /** The JDK's providers' registrations, as cached. */
    record JdkDoc(int format, String home, String version, List<ProviderRegistrations.Registrations> providers) {
    }

    /**
     * The registrations of the running JDK's providers, in its {@code java.security} order, from
     * the cache or read from its runtime image and kept there, by its home and version.
     *
     * @return the registrations of each of its providers that's the JDK's
     */
    List<ProviderRegistrations.Registrations> jdk() {
        final String home = System.getProperty("java.home");
        final String version = System.getProperty("java.version");
        final Path file = dir.resolve("jdk-" + CacheKey.of(CacheKey.build(), List.of(home, version)) + ".json");
        if (Files.isRegularFile(file)) {
            try {
                final JdkDoc doc = JSON.readValue(file.toFile(), JdkDoc.class);
                if (doc.format() == FORMAT) {
                    return doc.providers();
                }
            } catch (IOException e) {
                log.debugf("Can't read %s, reading the JDK again: %s", file, e.getMessage());
            }
        }
        final List<ProviderRegistrations.Registrations> providers = jdkProviders();
        try {
            Files.createDirectories(dir);
            final Path tmp = Files.createTempFile(dir, file.getFileName().toString(), ".tmp");
            JSON.writeValue(tmp.toFile(), new JdkDoc(FORMAT, home, version, providers));
            Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException e) {
            log.debugf("Can't keep the JDK's registrations in %s: %s", file, e.getMessage());
        }
        return providers;
    }

    /** The registrations of the running JDK's own providers, read without a cache. */
    static List<ProviderRegistrations.Registrations> jdkProviders() {
        return JdkProviders.read(null, null).providers().stream()
                .map(JdkProviders.Provider::registrations)
                .filter(r -> r != null)
                .toList();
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
