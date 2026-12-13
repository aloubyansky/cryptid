package io.github.aloubyansky.cryptid.cli;

import static io.github.aloubyansky.cryptid.cli.Cli.cryptid;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

import org.cyclonedx.model.Component;
import org.cyclonedx.model.Property;
import org.cyclonedx.model.component.evidence.Occurrence;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Runs the packaged uber-jar on the SBOM of a WildFly EE 42.0.1.Final server, the third benchmark
 * beside Keycloak's and Jenkins', and checks the CBOM it writes. See docs/wildfly-benchmark.md.
 *
 * <p>
 * The SBOM ({@code src/test/resources/wildfly-ee-42.0.1.Final.cdx.json}) was generated on
 * 2026-12-03 by provisioning the server with {@code src/test/wildfly-provisioning/pom.xml}: WildFly's
 * channel, with {@code jboss-cyclonedx=true} and wildfly-galleon-plugins overridden by a build
 * (8.2.6.Final-SNAPSHOT) that records the JBoss Modules dependency graph. CycloneDX 1.7: what the
 * server ships, all releases, with each module's artifacts depending on those of the modules it
 * depends on, and JARs bundled in others nested. The OpenSAML and Shibboleth artifacts are on
 * Shibboleth's repository, and a JBoss build of JSTL on JBoss' public one, which the run adds to
 * the resolver. Nested components are analyzed in the JARs bundling them, not resolved; the three
 * generic client JARs bundling some aren't Maven artifacts, and aren't analyzed.
 *
 * <p>
 * The application is WildFly's own artifacts and jboss-modules; the server's {@code main} is
 * supplied as an entry point ({@code src/test/resources/wildfly-entry-points.yaml}), as
 * jboss-modules loads it by reflection.
 *
 * <p>
 * Tagged {@code e2e}: it resolves 662 JARs, from Maven Central, JBoss' and Shibboleth's
 * repositories on first use. Run it with {@code mvn verify -Pe2e}. As for Keycloak, the assertions
 * check facts that should stay stable as the engine improves, and totals as lower bounds only.
 */
@Tag("e2e")
class WildFlyEndToEndIT {

    private static final String SBOM = "src/test/resources/wildfly-ee-42.0.1.Final.cdx.json";
    private static final String ENTRY_POINTS = "src/test/resources/wildfly-entry-points.yaml";
    private static final List<String> REPOSITORIES = List.of(
            "-Dquarkus.maven-resolver.repositories.jboss-public-repository-group.url="
                    + "https://repository.jboss.org/nexus/content/groups/public/",
            "-Dquarkus.maven-resolver.repositories.shibboleth.url=https://build.shibboleth.net/maven/releases/");
    private static final String ELYTRON = "org.wildfly.security/wildfly-elytron-";
    private static final String ELYTRON_VERSION = "/2.9.4.Final/org/wildfly/security/";
    private static final String SUBSYSTEM = "org.wildfly.core/wildfly-elytron-integration/34.0.1.Final/org/wildfly/extension/elytron/";

    @Test
    void generatesCbomForWildFly(@TempDir Path tmp) throws Exception {
        final Path output = tmp.resolve("cbom.json");
        cryptid(REPOSITORIES, SBOM, "-o", output.toString(), "--work-dir", tmp.resolve("work").toString(),
                "--application", "org.wildfly*:*", "--application", "org.jboss.modules:*", "--entry-points", ENTRY_POINTS)
                .then()
                .stdout()
                .hasLinesContaining("Resolved 662 of 662 artifacts", "Analyzed 662 artifacts", ", 0 failed",
                        "Application artifacts: [org.wildfly*:*, org.jboss.modules:*]", "Reachability: ")
                .doesNotHaveLinesContaining("Exception", "ERROR")
                .exitCodeIs(0)
                .execute(Duration.ofMinutes(20))
                .assertSuccess();

        final Cli.Cbom cbom = Cli.Cbom.read(output);
        assertEquals("pkg:generic/wildfly-ee@42.0.1.final", cbom.bom().getMetadata().getComponent().getPurl());
        assertTrue(cbom.assets().size() >= 450, "crypto assets: " + cbom.assets().size());
        assertTrue(cbom.occurrenceCount() >= 3300, "occurrences: " + cbom.occurrenceCount());
        // 101 since nested components are left to their parents: 141 before, 37 of them copies
        // nested in the client JARs and 3 angus components whose findings are angus-mail's
        assertTrue(cbom.assetsByComponent().size() >= 90, "components with assets: " + cbom.assetsByComponent().size());

        for (Component asset : cbom.assets()) {
            for (Occurrence o : Cli.Cbom.occurrences(asset)) {
                assertTrue(o.getLocation().split("/").length > 3, "location: " + o.getLocation());
            }
        }

        // SASL DIGEST-MD5, which the default configuration offers on the management and application
        // realms, reached from the server's main
        assertReached(cbom, "MD5", ELYTRON + "sasl-digest" + ELYTRON_VERSION + "sasl/digest/AbstractDigestMechanism.java");
        // HTTP DIGEST, the management interface's default mechanism
        assertReached(cbom, "MD5",
                ELYTRON + "http-digest" + ELYTRON_VERSION + "http/digest/DigestAuthenticationMechanism.java");
        // the subsystem's default SSL context
        assertReached(cbom, "TLS", SUBSYSTEM + "DefaultSSLContextService.java");
        // a value passed as a parameter: KeyStoreService's callers choose the certificates'
        // fingerprint digests, reported where they're chosen
        assertReached(cbom, "SHA-256", SUBSYSTEM + "KeyStoreService.java");
        // SCRAM's digests and HMACs, chosen in its mechanism enumeration
        assertTrue(
                cbom.find("HMAC-SHA-256", ELYTRON + "mechanism-scram" + ELYTRON_VERSION + "mechanism/scram/ScramMechanism.java")
                        .isPresent(),
                "HMAC-SHA-256 at ScramMechanism not found");
        // the credential store's encryption of its external storage, its size unstated: the cipher's key
        // isn't followed to it
        assertTrue(cbom.find("AES-CBC", ELYTRON + "credential-store" + ELYTRON_VERSION
                + "credential/store/impl/KeyStoreCredentialStore.java").isPresent(),
                "AES-CBC at KeyStoreCredentialStore not found");
    }

    /** Asserts that an asset of this name has an occurrence at this location that is reached. */
    private static void assertReached(Cli.Cbom cbom, String name, String location) {
        final Component asset = cbom.find(name, location)
                .orElseThrow(() -> new AssertionError(name + " at " + location + " not found"));
        final List<String> reached = asset.getProperties() == null ? List.of()
                : asset.getProperties().stream()
                        .filter(p -> "cryptid:reached".equals(p.getName()))
                        .map(Property::getValue)
                        .toList();
        assertTrue(Cli.Cbom.occurrences(asset).stream()
                .filter(o -> location.equals(o.getLocation()))
                .anyMatch(o -> reached.stream().anyMatch(r -> r.startsWith(o.getBomRef() + " "))),
                name + " at " + location + " isn't reached");
    }
}
