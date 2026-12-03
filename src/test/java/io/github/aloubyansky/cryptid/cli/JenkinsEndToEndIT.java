package io.github.aloubyansky.cryptid.cli;

import static io.github.aloubyansky.cryptid.cli.Cli.cryptid;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.component.evidence.Occurrence;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Runs the packaged uber-jar on the Jenkins 2.580.3 WAR's SBOM, the second benchmark beside
 * Keycloak's, and checks the CBOM it writes.
 *
 * <p>The SBOM ({@code src/test/resources/jenkins-2.580.3.war.cdx.json}) was generated on 2026-11-30
 * from Jenkins' {@code war} module at the tag {@code jenkins-2.580.3}, with
 * {@code dev.cyberstamp.maven.assembly.sbom:assembly-sbom-maven-plugin:0.1.11}'s {@code generate}
 * goal on the exploded WAR, CycloneDX 1.6: what ships, matched by content, with the module's
 * dependency graph and JARs bundled in others nested. Nested components are analyzed in their
 * parents, not resolved: winstone, bundled in the WAR with Jetty, isn't analyzed, as the WAR isn't a
 * JAR (docs/roadmap.md, step 7.5). Jenkins' own artifacts are on
 * repo.jenkins-ci.org, which the run adds to the resolver.
 *
 * <p>Tagged {@code e2e}: it resolves 78 JARs, from Maven Central and repo.jenkins-ci.org on first
 * use. Run it with {@code mvn verify -Pe2e}. As for Keycloak, the assertions check facts that
 * should stay stable as the engine improves, and totals as lower bounds only.
 */
@Tag("e2e")
class JenkinsEndToEndIT {

    private static final String SBOM = "src/test/resources/jenkins-2.580.3.war.cdx.json";
    private static final String JENKINS_REPO = "-Dquarkus.maven-resolver.repositories.\"repo.jenkins-ci.org\".url="
            + "https://repo.jenkins-ci.org/public/";
    private static final String CORE = "org.jenkins-ci.main/jenkins-core/2.580.3/";

    @Test
    void generatesCbomForJenkins(@TempDir Path tmp) throws Exception {
        final Path output = tmp.resolve("cbom.json");
        cryptid(List.of(JENKINS_REPO), SBOM, "-o", output.toString(), "--work-dir", tmp.resolve("work").toString())
                .then()
                    .stdout()
                        .hasLinesContaining("Resolved 78 of 78 artifacts", "Analyzed 78 artifacts", ", 0 failed",
                                "Application artifacts: those with groupId org.jenkins-ci.main")
                        .doesNotHaveLinesContaining("Exception", "ERROR", "Can't resolve")
                    .exitCodeIs(0)
                .execute(Duration.ofMinutes(20))
                .assertSuccess();

        final Cli.Cbom cbom = Cli.Cbom.read(output);
        assertEquals("pkg:maven/org.jenkins-ci.main/jenkins-war@2.580.3?type=war",
                cbom.bom().getMetadata().getComponent().getPurl());
        assertTrue(cbom.assets().size() >= 85, "crypto assets: " + cbom.assets().size());
        assertTrue(cbom.occurrenceCount() >= 500, "occurrences: " + cbom.occurrenceCount());

        for (Component asset : cbom.assets()) {
            for (Occurrence o : Cli.Cbom.occurrences(asset)) {
                assertTrue(o.getLocation().split("/").length > 3, "location: " + o.getLocation());
            }
        }

        // Jenkins' secrets: AES in CBC mode for the confidential keys, HMAC-SHA-256 for its MACs; the
        // cipher's size is its key's, 128 bits, from the cipher Secret.getCipher creates with this
        // caller's name, initialized here with its key
        assertTrue(cbom.find("AES-128-CBC-PKCS5", CORE + "jenkins/security/CryptoConfidentialKey.java").isPresent(),
                "AES-128-CBC-PKCS5 at CryptoConfidentialKey not found");
        assertTrue(cbom.find("HMAC-SHA-256", CORE + "jenkins/security/HMACConfidentialKey.java").isPresent(),
                "HMAC-SHA-256 at HMACConfidentialKey not found");
        // passwords: bcrypt by default, through Spring Security's encoder, which Jenkins' JBCryptEncoder extends
        assertTrue(cbom.find("bcrypt", CORE + "hudson/security/HudsonPrivateSecurityRealm.java").isPresent(),
                "bcrypt at HudsonPrivateSecurityRealm not found");
        // passwords in FIPS mode
        assertTrue(cbom.find("PBKDF2-HMAC-SHA-512", CORE + "hudson/security/HudsonPrivateSecurityRealm.java").isPresent(),
                "PBKDF2-HMAC-SHA-512 at HudsonPrivateSecurityRealm not found");
        // the CLI bundles Bouncy Castle, relocated under io.jenkins.cli.shaded: its occurrences are located in cli
        assertTrue(cbom.assets().stream().flatMap(a -> Cli.Cbom.occurrences(a).stream())
                        .anyMatch(o -> o.getLocation().startsWith("org.jenkins-ci.main/cli/2.580.3/io/jenkins/cli/shaded/org/bouncycastle/")),
                "no occurrence in the CLI's bundled Bouncy Castle");
    }
}
