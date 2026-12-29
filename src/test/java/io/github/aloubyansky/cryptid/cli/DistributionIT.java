package io.github.aloubyansky.cryptid.cli;

import static io.github.aloubyansky.cryptid.cli.Cli.cryptid;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import org.cyclonedx.model.Component;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.aloubyansky.cryptid.TestJars;

/**
 * Runs the packaged uber-jar on a distribution: a ZIP bundling an application JAR built by Maven,
 * which identifies itself with its {@code pom.properties}, and a JAR that doesn't.
 */
class DistributionIT {

    private static final Duration TIMEOUT = Duration.ofMinutes(5);
    private static final String APP = """
            package org.acme.dist;

            import java.security.MessageDigest;

            public class Hashing {
                public static byte[] hash(byte[] data) throws Exception {
                    return MessageDigest.getInstance("SHA-256").digest(data);
                }
            }
            """;

    /** A distribution alone: what it bundles is analyzed, each JAR identified by its own pom.properties. */
    @Test
    void distributionWithoutSbom(@TempDir Path tmp) throws Exception {
        final Path dist = distribution(tmp);
        final Path output = tmp.resolve("cbom.json");
        cryptid("--distribution", dist.toString(), "-o", output.toString(), "--no-reachability")
                .then()
                .stdout()
                .hasLinesContaining("Read dist.zip: 2 bundled JARs",
                        "Bundled JARs no SBOM component names: 1 identified by their pom.properties, 1 not analyzed",
                        "Resolved 1 of 1 artifacts, 1 of them bundled")
                .doesNotHaveLinesContaining("Exception", "ERROR")
                .exitCodeIs(0)
                .execute(TIMEOUT)
                .assertSuccess();
        final Cli.Cbom cbom = Cli.Cbom.read(output);
        assertEquals("dist.zip", cbom.bom().getMetadata().getComponent().getName());
        assertEquals(Set.of("pkg:maven/org.acme/dist-app@1.0"), cbom.assetsByComponent().keySet());
    }

    /** An SBOM claiming a file the distribution doesn't have doesn't describe it: the run fails. */
    @Test
    void sbomNotMatchingTheDistribution(@TempDir Path tmp) throws Exception {
        final Path dist = distribution(tmp);
        final Path sbom = tmp.resolve("sbom.json");
        Files.writeString(sbom, """
                {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                 "components": [{"type": "library", "bom-ref": "other", "group": "org.acme", "name": "other", "version": "1.0",
                   "purl": "pkg:maven/org.acme/other@1.0",
                   "hashes": [{"alg": "SHA-256", "content": "%s"}]}]}
                """.formatted("0".repeat(64)));
        final Path output = tmp.resolve("cbom.json");
        cryptid(sbom.toString(), "--distribution", dist.toString(), "-o", output.toString(), "--no-reachability")
                .then()
                .stdout().hasLinesContaining("The SBOM doesn't match the distribution: 1 of its 1 components with a SHA-256",
                        "pkg:maven/org.acme/other@1.0")
                .exitCodeIs(3)
                .execute(TIMEOUT)
                .assertSuccess();
        assertTrue(Files.notExists(output), "no CBOM is written");
    }

    /**
     * A JAR the SBOM lists that is no Maven artifact is analyzed as its component, its copies of an artifact's classes in place
     * of theirs.
     */
    @Test
    void aJarThatIsNoMavenArtifact(@TempDir Path tmp) throws Exception {
        final Path app = TestJars.compile(tmp, "dist-app", Map.of("org/acme/dist/Hashing.java", APP), null);
        final Path generated = TestJars.compile(tmp, "generated",
                Map.of("org/acme/gen/Generated.java",
                        APP.replace("org.acme.dist", "org.acme.gen").replace("Hashing", "Generated")
                                .replace("SHA-256", "SHA-512")),
                null);
        final Path changed = TestJars.compile(tmp, "changed",
                Map.of("org/acme/dist/Hashing.java", APP.replace("SHA-256", "SHA-384")), null);
        final Path dist = zip(tmp, app, generated, changed);
        final Path sbom = tmp.resolve("sbom.json");
        Files.writeString(sbom, """
                {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": [%s, %s, %s]}
                """.formatted(component("pkg:maven/org.acme/dist-app@1.0", app),
                component("pkg:generic/generated.jar@1.0", generated), component("pkg:generic/changed.jar@1.0", changed)));
        final Path output = tmp.resolve("cbom.json");
        cryptid(sbom.toString(), "--distribution", dist.toString(), "-o", output.toString(), "--no-reachability")
                .then()
                .stdout()
                .hasLinesContaining("Resolved 3 of 3 artifacts, 3 of them bundled",
                        "pkg:generic/changed.jar@1.0: its 1 copies of classes of 1 artifacts are analyzed in place of theirs")
                .doesNotHaveLinesContaining("Exception", "ERROR")
                .exitCodeIs(0)
                .execute(TIMEOUT)
                .assertSuccess();
        final Cli.Cbom cbom = Cli.Cbom.read(output);
        assertEquals(Set.of("pkg:maven/org.acme/dist-app@1.0", "pkg:generic/generated.jar@1.0"),
                cbom.assetsByComponent().keySet());
        // the changed copy's digest, not the original's, which never runs
        assertEquals(Set.of("SHA-384", "SHA-512"), cbom.assets().stream().map(Component::getName).collect(Collectors.toSet()));
    }

    private static String component(String purl, Path jar) {
        return """
                {"type": "library", "bom-ref": "%s", "name": "%s", "version": "1.0", "purl": "%s",
                 "hashes": [{"alg": "SHA-256", "content": "%s"}]}"""
                .formatted(purl, purl.substring(purl.lastIndexOf('/') + 1, purl.indexOf('@')), purl, Distribution.sha256(jar));
    }

    @Test
    void needsAnSbomOrADistribution(@TempDir Path tmp) {
        cryptid("-o", tmp.resolve("cbom.json").toString(), "--no-reachability")
                .then()
                .stdout().hasLinesContaining("Give an SBOM, a distribution with --distribution, or both")
                .exitCodeIs(2)
                .execute(TIMEOUT)
                .assertSuccess();
    }

    /** A ZIP bundling an application JAR with its pom.properties, and one without. */
    private static Path distribution(Path tmp) throws Exception {
        final Path app = TestJars.compile(tmp, "dist-app", Map.of("org/acme/dist/Hashing.java", APP), null,
                Map.of("META-INF/maven/org.acme/dist-app/pom.properties",
                        "groupId=org.acme\nartifactId=dist-app\nversion=1.0\n"));
        final Path anonymous = TestJars.compile(tmp, "anonymous", Map.of("org/acme/anon/Anon.java",
                "package org.acme.anon; public class Anon {}"), null);
        return zip(tmp, app, anonymous);
    }

    /** A ZIP bundling JARs. */
    private static Path zip(Path tmp, Path... jars) throws Exception {
        final Path dist = tmp.resolve("dist.zip");
        try (OutputStream out = Files.newOutputStream(dist); ZipOutputStream zip = new ZipOutputStream(out)) {
            for (Path jar : jars) {
                zip.putNextEntry(new ZipEntry("dist/lib/" + jar.getFileName()));
                zip.write(Files.readAllBytes(jar));
                zip.closeEntry();
            }
        }
        return dist;
    }
}
