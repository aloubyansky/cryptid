package io.github.aloubyansky.cryptid.cli;

import static io.github.aloubyansky.cryptid.cli.Cli.cryptid;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.cyclonedx.model.Component;
import org.cyclonedx.model.component.evidence.Occurrence;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Runs the packaged uber-jar on the Keycloak 26.8.2 SBOM, as a user would, and checks the CBOM it
 * writes.
 *
 * <p>
 * The root component's artifact, the distribution ZIP, is read for what it bundles: all 477 JARs
 * are analyzed from it, each matched to its SBOM component by SHA-256. Two differ from Maven
 * Central's ({@code keycloak-quarkus-server-app}, {@code h2}): the ZIP's are what ships.
 *
 * <p>
 * Tagged {@code e2e} and excluded from the default build: it resolves the ZIP, about 200 MB, from
 * the configured Maven repositories (Maven Central on first use), takes about half a minute and needs
 * several GB of heap (the JVM default, a quarter of the RAM, is enough on a 32 GB machine). Run it
 * with {@code mvn verify -Pe2e}.
 *
 * <p>
 * The assertions check facts that should stay stable as the engine improves: every artifact
 * analyzed, values resolved across JARs and through interfaces where Keycloak chooses them, assets
 * linked to the components they're located in, and well-formed occurrences. Totals are checked as
 * lower bounds only.
 */
@Tag("e2e")
class KeycloakEndToEndIT {

    private static final String SBOM = "src/test/resources/keycloak-26.8.2.zip.cdx.json";
    private static final String SERVICES = "pkg:maven/org.keycloak/keycloak-services@26.8.2";

    @Test
    void generatesCbomForKeycloak(@TempDir Path tmp) throws Exception {
        final Path output = tmp.resolve("cbom.json");
        cryptid(SBOM, "-o", output.toString(), "--work-dir", tmp.resolve("work").toString())
                .then()
                .stdout()
                .hasLinesContaining("Read keycloak-quarkus-dist-26.8.2.zip: 483 bundled JARs",
                        "Resolved 477 of 477 artifacts, 477 of them bundled", "Analyzed 477 artifacts", ", 0 failed",
                        "call graph: ")
                .doesNotHaveLinesContaining("Exception", "ERROR")
                .exitCodeIs(0)
                .execute(Duration.ofMinutes(20))
                .assertSuccess();

        final Cli.Cbom cbom = Cli.Cbom.read(output);
        scoreAgainstTheReference(output);
        assertEquals("pkg:maven/org.keycloak/keycloak-quarkus-dist@26.8.2?type=zip",
                cbom.bom().getMetadata().getComponent().getPurl());
        // 650 since fields are read per object: xmlsec's registration rows no lookup chooses are gone;
        // 525 since provider resolution: Bouncy Castle's SPI classes no reached use resolves to are too
        assertTrue(cbom.assets().size() >= 500, "crypto assets: " + cbom.assets().size());
        assertTrue(cbom.occurrenceCount() >= 2400, "occurrences: " + cbom.occurrenceCount());
        assertTrue(cbom.assetsByComponent().size() >= 66, "components with assets: " + cbom.assetsByComponent().size());

        // every occurrence is located in an artifact (groupId/artifactId/version/...), and carries no
        // placeholder positions: bytecode has no column offsets, and some JARs no line tables
        for (Component asset : cbom.assets()) {
            for (Occurrence o : Cli.Cbom.occurrences(asset)) {
                assertTrue(o.getLocation().split("/").length > 3, "location: " + o.getLocation());
                assertTrue(o.getLine() == null || o.getLine() > 0, "line: " + o.getLine() + " at " + o.getLocation());
                assertNull(o.getOffset(), "offset at " + o.getLocation());
            }
        }

        // a value passed across JARs: keycloak-services passes "SHA1" to keycloak-core's
        // HashUtils.hash, which calls MessageDigest.getInstance; reported where it is chosen
        final Component sha1 = cbom
                .find("SHA-1", "org.keycloak/keycloak-services/26.8.2/org/keycloak/services/util/DPoPUtil.java")
                .orElseThrow(() -> new AssertionError("SHA-1 at DPoPUtil not found"));
        assertTrue(cbom.linked(SERVICES, sha1), "SHA-1 at DPoPUtil isn't linked to keycloak-services");

        // a value passed through an interface: KeyUtils calls the CryptoProvider SPI, whose
        // implementations create the key pair generator; its size is KeyUtils' parameter, so none
        assertTrue(cbom.find("RSA", "org.keycloak/keycloak-common/26.8.2/org/keycloak/common/util/KeyUtils.java").isPresent(),
                "RSA at KeyUtils not found");
    }

    /**
     * Scores the CBOM against the reference CBOM of the release (docs/reference-cbom.md), writes the
     * score to {@code target/reference-score.txt}, and fails when an expected asset the baseline has
     * found isn't any more. Run with {@code -Dreference.updateBaseline=true} to record the outcomes.
     */
    private static void scoreAgainstTheReference(Path cbom) throws Exception {
        final Path baseline = Path.of("src/test/resources/reference/keycloak-26.8.2.baseline.tsv");
        final ReferenceScore.Result score = ReferenceScore.score(cbom,
                Path.of("src/test/resources/reference/keycloak-26.8.2.yaml"));
        final List<String> report = new ArrayList<>(score.report());
        if (Boolean.getBoolean("reference.updateBaseline")) {
            ReferenceScore.write(score, baseline);
            report.add("Baseline written to " + baseline);
        } else {
            final Map<String, List<String>> diff = ReferenceScore.compare(score, baseline);
            if (!diff.get("improvements").isEmpty()) {
                report.add("Found since the baseline (rerun with -Dreference.updateBaseline=true to record them):");
                diff.get("improvements").forEach(k -> report.add("  " + k));
            }
            assertTrue(diff.get("regressions").isEmpty(), "Expected assets found in the baseline and not any more:\n  "
                    + String.join("\n  ", diff.get("regressions")));
        }
        Files.createDirectories(Path.of("target"));
        Files.write(Path.of("target/reference-score.txt"), report);
        report.forEach(System.out::println);
    }
}
