package io.github.aloubyansky.cryptid.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The reference CBOM's scoring rules, on a small CBOM and reference. */
class ReferenceScoreTest {

    private static final String CBOM = """
            {"components": [
              %s
            ]}
            """;

    private static String asset(String name, String type, String primitive, String materialType, String cls, String method,
            int line) {
        final String props = "algorithm".equals(type) ? "\"algorithmProperties\": {\"primitive\": \"" + primitive + "\"}"
                : "related-crypto-material".equals(type)
                        ? "\"relatedCryptoMaterialProperties\": {\"type\": \"" + materialType + "\"}"
                        : "";
        return """
                {"name": "%s", "cryptoProperties": {"assetType": "%s"%s},
                 "evidence": {"occurrences": [{"location": "org.acme/app/1.0/org/acme/X.java", "line": %d, "symbol": "%s#%s"}]}}
                """.formatted(name, type, props.isEmpty() ? "" : ", " + props, line, cls, method);
    }

    @Test
    void scoresFoundExactMissedAndExtra(@TempDir Path tmp) throws Exception {
        final Path cbom = tmp.resolve("cbom.json");
        Files.writeString(cbom, CBOM.formatted(String.join(",", List.of(
                // a signature with its digest
                asset("RSA-PKCS1-1.5-SHA-256", "algorithm", "signature", null, "org.acme.X", "sign()V", 10),
                asset("SHA-256", "algorithm", "hash", null, "org.acme.X", "sign()V", 10),
                // a key wrap under its family's name
                asset("AES", "algorithm", "key-wrap", null, "org.acme.X", "wrap()V", 20),
                // a key with a label for an algorithm, and the label as an algorithm
                asset("RAW", "algorithm", "other", null, "org.acme.X", "key()V", 30),
                asset("secret-key@RAW", "related-crypto-material", null, "secret-key", "org.acme.X", "key()V", 30),
                // chosen by a caller
                asset("SHA-512", "algorithm", "hash", null, "org.acme.Caller", "call()V", 40)))));
        final Path reference = tmp.resolve("reference.yaml");
        Files.writeString(reference, """
                entries:
                  - at: {component: "pkg:maven/org.acme/app@1.0", class: org.acme.X, method: "sign()V", line: 10}
                    assets:
                      - {name: RSA-PKCS1-1.5-SHA-256, primitive: signature, uses: [SHA-256]}
                      - {name: Ed25519, primitive: signature}
                    status: reviewed
                  - at: {component: "pkg:maven/org.acme/app@1.0", class: org.acme.X, method: "wrap()V", line: 20}
                    assets: [{name: AES-KW, primitive: key-wrap}]
                    status: reviewed
                  - at: {component: "pkg:maven/org.acme/app@1.0", class: org.acme.X, method: "key()V", line: 30}
                    assets: [{name: secret-key, type: related-crypto-material, material-type: secret-key, for: [HMAC-SHA-1]}]
                    status: reviewed
                  - at: {component: "pkg:maven/org.acme/app@1.0", class: org.acme.X, method: "digest()V", line: 50}
                    assets: []
                    chosen-at:
                      - at: {class: org.acme.Caller, line: 40}
                        assets: [{name: SHA-512, primitive: hash}]
                    status: reviewed
                  - at: {component: "pkg:maven/org.acme/app@1.0", class: org.acme.X, method: "draft()V", line: 60}
                    assets: null
                    status: draft
                """);
        final ReferenceScore.Result r = ReferenceScore.score(cbom, reference);
        final Map<String, ReferenceScore.Outcome> byAsset = r.outcomes().stream()
                .collect(Collectors
                        .toMap(o -> o.asset().split(" ")[0] + "@" + o.site().substring(o.site().lastIndexOf('|') + 1), o -> o));
        // the signature, exactly; its digest isn't an extra
        assertTrue(byAsset.get("RSA-PKCS1-1.5-SHA-256@10").exact());
        // a variant not reported
        assertTrue(!byAsset.get("Ed25519@10").found());
        // found by its family, not exactly
        assertTrue(byAsset.get("AES-KW@20").found());
        assertTrue(!byAsset.get("AES-KW@20").exact());
        // the key is there, for the wrong algorithm; its label as an algorithm is an extra
        assertTrue(byAsset.get("secret-key@30").found());
        assertTrue(!byAsset.get("secret-key@30").exact());
        // the caller's choice, at the caller's line
        assertTrue(byAsset.get("SHA-512@40").exact());
        assertEquals(5, r.outcomes().size(), r.outcomes().toString());
        assertEquals(Map.of("org.acme:app:1.0|org.acme.X|key()V|30", List.of("RAW")), r.extras());
    }

    @Test
    void readsCallersInOtherArtifactsAndSitesThatNeverRun(@TempDir Path tmp) throws Exception {
        final Path cbom = tmp.resolve("cbom.json");
        Files.writeString(cbom, CBOM.formatted("""
                {"name": "EC-secp384r1", "cryptoProperties": {"assetType": "algorithm",
                   "algorithmProperties": {"primitive": "signature"}},
                 "properties": [{"name": "cryptid:reached", "value": "o1 0 runtime"}],
                 "evidence": {"occurrences": [{"bom-ref": "o1", "location": "org.other/lib/2.0/org/other/Y.java",
                   "line": 7, "symbol": "org.other.Y#a()V"}]}}
                """));
        final Path reference = tmp.resolve("reference.yaml");
        Files.writeString(reference, """
                entries:
                  - at: {component: "pkg:maven/org.acme/app@1.0", class: org.acme.X, method: "a()V", line: 10}
                    assets: []
                    chosen-at:
                      - at: {component: "pkg:maven/org.other/lib@2.0", class: org.other.Y, line: 7}
                        assets: [{name: EC, primitive: signature, parameters: {curve: secp384r1}}]
                        reached: false
                    status: reviewed
                """);
        final ReferenceScore.Result r = ReferenceScore.score(cbom, reference);
        // the curve in the name isn't a different name
        assertTrue(r.outcomes().size() == 1 && r.outcomes().get(0).exact(), r.outcomes().toString());
        assertEquals(Set.of("org.other:lib:2.0|org.other.Y|7"), r.notRun());
    }

    @Test
    void checksThatASizeTheCodeFixesIsStated(@TempDir Path tmp) throws Exception {
        final Path cbom = tmp.resolve("cbom.json");
        final String sized = """
                {"name": "%s", "cryptoProperties": {"assetType": "algorithm",
                   "algorithmProperties": {"primitive": "block-cipher"%s}},
                 "evidence": {"occurrences": [{"location": "org.acme/app/1.0/org/acme/X.java", "line": %d, "symbol": "org.acme.X#a()V"}]}}
                """;
        Files.writeString(cbom, CBOM.formatted(sized.formatted("AES-128-CBC", ", \"parameterSetIdentifier\": \"128\"", 10)
                + "," + sized.formatted("AES-CBC", "", 20) + "," + sized.formatted("AES-CBC", "", 30)));
        final Path reference = tmp.resolve("reference.yaml");
        final String entry = """
                  - at: {component: "pkg:maven/org.acme/app@1.0", class: org.acme.X, method: "a()V", line: %d}
                    assets: [{name: AES-CBC, primitive: block-cipher, parameters: {size: %s}}]
                    status: reviewed
                """;
        Files.writeString(reference, "entries:\n" + entry.formatted(10, "128") + entry.formatted(20, "128")
                + entry.formatted(30, "{configured: by the user}"));
        final ReferenceScore.Result r = ReferenceScore.score(cbom, reference);
        // the size in the name isn't a different name; a size that isn't fixed isn't asked for
        assertTrue(r.outcomes().stream().allMatch(ReferenceScore.Outcome::exact), r.outcomes().toString());
        assertEquals(Map.of("org.acme:app:1.0|org.acme.X|a()V|10\tAES-CBC", true,
                "org.acme:app:1.0|org.acme.X|a()V|20\tAES-CBC", false), r.sizes());
    }

    @Test
    void checksThatAUseSeenRunningIsMarkedReached(@TempDir Path tmp) throws Exception {
        final Path cbom = tmp.resolve("cbom.json");
        Files.writeString(cbom,
                """
                        {"components": [
                          {"name": "SHA-256", "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "hash"}},
                           "properties": [{"name": "cryptid:reached", "value": "c/occurrence/1 2 http GET /x"},
                                          {"name": "cryptid:reached", "value": "c/occurrence/4 0 runtime"}],
                           "evidence": {"occurrences": [
                             {"bom-ref": "c/occurrence/1", "location": "org.acme/app/1.0/org/acme/X.java", "line": 10, "symbol": "org.acme.X#a()V"},
                             {"bom-ref": "c/occurrence/2", "location": "org.acme/app/1.0/org/acme/X.java", "line": 20, "symbol": "org.acme.X#b()V"},
                             {"bom-ref": "c/occurrence/3", "location": "org.acme/app/1.0/org/acme/X.java", "line": 30, "symbol": "org.acme.X#c()V"},
                             {"bom-ref": "c/occurrence/4", "location": "org.acme/app/1.0/org/acme/X.java", "line": 40, "symbol": "org.acme.X#d()V"}]}}]}
                        """);
        final Path reference = tmp.resolve("reference.yaml");
        Files.writeString(reference, """
                entries:
                  - at: {component: "pkg:maven/org.acme/app@1.0", class: org.acme.X, method: "a()V", line: 10}
                    assets: [{name: SHA-256, primitive: hash}]
                    reached: true
                    status: reviewed
                  - at: {component: "pkg:maven/org.acme/app@1.0", class: org.acme.X, method: "b()V", line: 20}
                    assets: [{name: SHA-256, primitive: hash}]
                    reached: true
                    status: reviewed
                  - at: {component: "pkg:maven/org.acme/app@1.0", class: org.acme.X, method: "c()V", line: 30}
                    assets: [{name: SHA-256, primitive: hash}]
                    reached: unknown
                    status: reviewed
                  - at: {component: "pkg:maven/org.acme/app@1.0", class: org.acme.X, method: "e()V", line: 50}
                    assets: []
                    chosen-at:
                      - at: {class: org.acme.X, line: 40}
                        reached: true
                        assets: [{name: SHA-256, primitive: hash}]
                    reached: true
                    status: reviewed
                  - at: {component: "pkg:maven/org.acme/app@1.0", class: org.acme.X, method: "f()V", line: 60}
                    assets: [{name: SHA-256, primitive: hash}]
                    reached: true
                    status: reviewed
                """);
        final ReferenceScore.Result r = ReferenceScore.score(cbom, reference);
        // line 30 isn't judged; line 60's asset isn't in the CBOM, which recall counts
        assertEquals(Map.of("org.acme:app:1.0|org.acme.X|a()V|10", true, "org.acme:app:1.0|org.acme.X|b()V|20", false,
                "org.acme:app:1.0|org.acme.X|40", true), r.reached());

        // a mark lost since the baseline is a regression
        final Path baseline = tmp.resolve("baseline.tsv");
        ReferenceScore.write(r, baseline);
        final ReferenceScore.Result lost = new ReferenceScore.Result(r.outcomes(), r.extras(), r.unknowns(),
                Map.of("org.acme:app:1.0|org.acme.X|a()V|10", false, "org.acme:app:1.0|org.acme.X|b()V|20", true), r.sizes(),
                r.notRun());
        assertEquals(Map.of("regressions", List.of("org.acme:app:1.0|org.acme.X|a()V|10\treached"), "improvements",
                List.of("org.acme:app:1.0|org.acme.X|b()V|20\treached")), ReferenceScore.compare(lost, baseline));
    }
}
