package io.github.aloubyansky.cryptid.cli;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.DigestOutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * What a file bundles: the JARs inside it, at any depth, each extracted once by its content, and
 * the SHA-256 of every file it holds, for matching an SBOM's components to what ships (see the
 * README's distribution archives). A file is read by what's in it, whatever its type: a WAR, a
 * distribution ZIP, a JAR bundling others; a plain JAR bundles nothing.
 */
final class Distribution {

    /**
     * A JAR a file bundles.
     *
     * @param path its path in the file, through the JARs bundling it, e.g. {@code lib/a.jar!/b.jar}
     * @param sha256 its SHA-256, lower-case hex
     * @param file where it's extracted, named by its hash
     * @param coordinates the {@code groupId:artifactId:version} of each {@code pom.properties} under
     *        its {@code META-INF/maven}: one for a JAR built by Maven, several for one shading others,
     *        none for others
     */
    record Bundled(String path, String sha256, Path file, List<String> coordinates) {
    }

    private static final HexFormat HEX = HexFormat.of();

    private final Path source;
    private final List<Bundled> jars;
    /** SHA-256 -> the bundled JAR with that content, the first found */
    private final Map<String, Bundled> jarsByHash;
    /** SHA-256 of the source, every file it holds, and every JAR bundled at any depth */
    private final Set<String> hashes;

    private Distribution(Path source, List<Bundled> jars, Set<String> hashes) {
        this.source = source;
        this.jars = List.copyOf(jars);
        this.hashes = Set.copyOf(hashes);
        final Map<String, Bundled> byHash = new HashMap<>();
        jars.forEach(j -> byHash.putIfAbsent(j.sha256(), j));
        this.jarsByHash = Map.copyOf(byHash);
    }

    /**
     * Reads what a file bundles.
     *
     * @param file the file, e.g. a distribution ZIP or a WAR
     * @param extractTo the directory to extract bundled JARs into, as {@code <sha256>.jar}; a JAR
     *        already there isn't written again
     * @return what it bundles
     * @throws IOException if the file can't be read as a ZIP, or a JAR can't be extracted
     */
    static Distribution read(Path file, Path extractTo) throws IOException {
        Files.createDirectories(extractTo);
        final List<Bundled> jars = new ArrayList<>();
        final Set<String> hashes = new HashSet<>();
        // the file itself, e.g. the root component's WAR the SBOM lists
        hashes.add(sha256(file));
        read(file, "", extractTo, true, jars, hashes);
        return new Distribution(file, jars, hashes);
    }

    /** Reads a ZIP's entries: every file's hash if {@code allFiles}, and the JARs, recursively. */
    private static void read(Path zip, String prefix, Path extractTo, boolean allFiles, List<Bundled> jars, Set<String> hashes)
            throws IOException {
        try (ZipFile z = new ZipFile(zip.toFile())) {
            final Enumeration<? extends ZipEntry> entries = z.entries();
            while (entries.hasMoreElements()) {
                final ZipEntry e = entries.nextElement();
                if (e.isDirectory()) {
                    continue;
                }
                final boolean jar = e.getName().endsWith(".jar");
                if (!jar && !allFiles) {
                    continue;
                }
                final MessageDigest digest = sha256();
                if (!jar) {
                    try (InputStream in = z.getInputStream(e);
                            OutputStream out = new DigestOutputStream(OutputStream.nullOutputStream(), digest)) {
                        in.transferTo(out);
                    }
                    hashes.add(HEX.formatHex(digest.digest()));
                    continue;
                }
                final Path tmp = Files.createTempFile(extractTo, "bundled", ".tmp");
                try {
                    try (InputStream in = z.getInputStream(e);
                            OutputStream out = new DigestOutputStream(Files.newOutputStream(tmp), digest)) {
                        in.transferTo(out);
                    }
                    final String sha = HEX.formatHex(digest.digest());
                    final Path target = extractTo.resolve(sha + ".jar");
                    if (Files.exists(target)) {
                        Files.delete(tmp);
                    } else {
                        Files.move(tmp, target, StandardCopyOption.ATOMIC_MOVE);
                    }
                    final String path = prefix + e.getName();
                    hashes.add(sha);
                    jars.add(new Bundled(path, sha, target, coordinates(target)));
                    // the JARs it bundles in turn
                    read(target, path + "!/", extractTo, false, jars, hashes);
                } finally {
                    Files.deleteIfExists(tmp);
                }
            }
        }
    }

    /** The coordinates in a JAR's {@code META-INF/maven/** /pom.properties}, sorted. */
    private static List<String> coordinates(Path jar) throws IOException {
        final List<String> result = new ArrayList<>(1);
        try (ZipFile z = new ZipFile(jar.toFile())) {
            final Enumeration<? extends ZipEntry> entries = z.entries();
            while (entries.hasMoreElements()) {
                final ZipEntry e = entries.nextElement();
                if (!e.getName().startsWith("META-INF/maven/") || !e.getName().endsWith("/pom.properties")) {
                    continue;
                }
                final Properties p = new Properties();
                try (InputStream in = z.getInputStream(e)) {
                    p.load(in);
                }
                final String g = p.getProperty("groupId");
                final String a = p.getProperty("artifactId");
                final String v = p.getProperty("version");
                if (g != null && a != null && v != null) {
                    result.add(g + ":" + a + ":" + v);
                }
            }
        }
        result.sort(null);
        return List.copyOf(result);
    }

    /**
     * The classes of a JAR.
     *
     * @param jar the JAR
     * @return the names of its class entries
     * @throws IOException if it can't be read
     */
    static Set<String> classEntries(Path jar) throws IOException {
        try (ZipFile z = new ZipFile(jar.toFile())) {
            return z.stream().map(ZipEntry::getName).filter(n -> n.endsWith(".class")).collect(Collectors.toSet());
        }
    }

    /**
     * Writes a JAR with some of its classes replaced by another JAR's, or left out.
     *
     * @param jar the JAR
     * @param classes the names of the class entries to replace
     * @param from the JAR to take them from, or {@code null} to leave them out
     * @param writeTo the directory to write to, as {@code <sha256>.jar}: the same file for the same input
     * @return the file written
     * @throws IOException if a JAR can't be read or written
     */
    static Path replacing(Path jar, Set<String> classes, Path from, Path writeTo) throws IOException {
        final Path target = Files.createTempFile(writeTo, "replacing", ".tmp");
        try (ZipFile original = new ZipFile(jar.toFile());
                ZipFile changed = from == null ? null : new ZipFile(from.toFile());
                ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(target))) {
            final Enumeration<? extends ZipEntry> entries = original.entries();
            while (entries.hasMoreElements()) {
                final ZipEntry e = entries.nextElement();
                final boolean replaced = classes.contains(e.getName());
                if (replaced && changed == null) {
                    continue;
                }
                final ZipEntry written = new ZipEntry(e.getName());
                // else it's the time of writing, and the content differs from run to run
                written.setTimeLocal(LocalDateTime.of(1980, 1, 1, 0, 0));
                out.putNextEntry(written);
                try (InputStream in = replaced ? changed.getInputStream(changed.getEntry(e.getName()))
                        : original.getInputStream(e)) {
                    in.transferTo(out);
                }
                out.closeEntry();
            }
        }
        return Files.move(target, writeTo.resolve(sha256(target) + ".jar"), StandardCopyOption.REPLACE_EXISTING);
    }

    /**
     * The SHA-256 of a file.
     *
     * @param file the file
     * @return its hash, lower-case hex
     * @throws UncheckedIOException if it can't be read
     */
    static String sha256(Path file) {
        final MessageDigest digest = sha256();
        try (InputStream in = Files.newInputStream(file);
                OutputStream out = new DigestOutputStream(OutputStream.nullOutputStream(), digest)) {
            in.transferTo(out);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return HEX.formatHex(digest.digest());
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * The file read.
     *
     * @return its path
     */
    Path source() {
        return source;
    }

    /**
     * The JARs bundled, at any depth, in the order found.
     *
     * @return the JARs
     */
    List<Bundled> jars() {
        return jars;
    }

    /**
     * The bundled JAR with a content.
     *
     * @param sha256 the content's SHA-256, hex, either case
     * @return the JAR, or {@code null} if none has it
     */
    Bundled jar(String sha256) {
        return jarsByHash.get(sha256.toLowerCase(Locale.ROOT));
    }

    /**
     * Whether the file is, or holds, a file with a content: one of its own entries, or a JAR bundled
     * at any depth.
     *
     * @param sha256 the content's SHA-256, hex, either case
     * @return {@code true} if it does
     */
    boolean has(String sha256) {
        return hashes.contains(sha256.toLowerCase(Locale.ROOT));
    }
}
