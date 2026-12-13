package io.github.aloubyansky.cryptid.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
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
}
