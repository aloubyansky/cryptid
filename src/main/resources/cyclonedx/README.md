# CycloneDX's cryptography registry

`cryptography-defs.json` is CycloneDX's registry of cryptographic algorithm families, their
variants' naming patterns and elliptic curves, copied unchanged from the CycloneDX specification
repository under the Apache License 2.0:

- source: https://github.com/CycloneDX/specification/blob/5fee6af48d43c751dc6a5b31138f06af2b10bac5/schema/cryptography-defs.json
- commit: `5fee6af48d43c751dc6a5b31138f06af2b10bac5` (2026-11-19), `lastUpdated` 2026-02-24

cryptid matches algorithm names against the patterns to write 1.7's `algorithmFamily`, and writes
only the families the schema of the CycloneDX library accepts. To update, replace the file with a
newer one from the same place and update the commit above.
