# Reference CBOM for Keycloak 26.8.2

Status: design, proposed 2026-12-03, for review before any entry is written.

## Why

Nothing tells us today how complete or correct Keycloak's CBOM is. Comparisons so far measured cryptid against itself (per-occurrence diffs between versions), against sonar-cryptography's fixtures, against another tool once (crypto-finder, 2026-11-09, see [coverage-gaps.md](coverage-gaps.md)), and against a small generated ground truth (BF-CBOM's micro project, 14 uses). None of them says what share of what Keycloak ships is reported, and reported right. The reference CBOM is that measure: a reviewed list of what a correct CBOM of the Keycloak 26.8.2 release contains, kept in the repository, and a test that scores cryptid's CBOM against it.

It measures the completeness criteria agreed on 2026-12-03:

1. recall: every call in what ships that chooses or performs cryptography is reported, at its line;
2. identity: name, primitive, mode, padding right;
3. parameters: stated when the code fixes them, never otherwise; several possibilities listed; configured values said to be configured;
4. relations: keys linked to their algorithms, dependencies per occurrence;
5. reachability: reached or not, rightly;
6. provenance: which provider serves a reached use.

Phase 1 covers 1, 2, 3 and 5. Relations and provenance get entries once 5.3 (dependencies per occurrence) and the JDK as a component are decided.

## What the reference describes

The release, not the SBOM: the files of `keycloak-26.8.2.zip`, as Keycloak publishes it. Measured on 2026-12-03:

- the JARs cryptid resolves from Maven are byte for byte the ZIP's, 478 of 480, so today's SBOM-driven run analyzes what ships; the two others are `lib/app/keycloak.jar`, a launcher Quarkus generates, and H2;
- the test SBOM is derived from the ZIP (`src/test/scripts/ReleaseSbom.java`): it came from a build of keycloak/keycloak#51743 (distribution SBOM generation, open) with the versions changed, listing 57 components the release doesn't ship, what that build adds, which are removed, and the PR build's SHA-256, which are the ZIP's files' now; every file of the ZIP is listed and every hash matches;
- `lib/quarkus/generated-bytecode.jar` and `transformed-bytecode.jar` reference no crypto API: no entries, but they matter for reachability;
- `conf/keycloak.conf` sets nothing and `conf/truststores` is empty: configured assets are options' defaults.

Entries are keyed independently of how cryptid got the code, so that the SBOM-driven run and a later `--distribution` run (step 7.1) are scored against the same entries.

## An entry

One per call site that chooses or performs cryptography, in YAML (`src/test/resources/reference/keycloak-26.8.2.yaml`):

```yaml
- at:
    component: pkg:maven/org.keycloak/keycloak-core@26.8.2   # or a path in the ZIP, for a file without a purl
    class: org.keycloak.jose.jws.crypto.RSAProvider
    method: getSignature(Lorg/keycloak/jose/jws/Algorithm;)Ljava/security/Signature;
    line: 57
  api: java.security.Signature#getInstance(java.lang.String)
  assets:                      # what a correct CBOM reports here
    - name: RSA-PKCS1-1.5-SHA-256
      primitive: signature
      functions: [sign]
      parameters: none         # none | a value | possibilities: [...] | configured: <option>
    - name: RSA-PSS
      ...
  reached: true                # true | false | unknown (not judged)
  status: reviewed             # reviewed | expected-not-yet
  needs: []                    # for expected-not-yet: distribution | configuration | jdk | <roadmap item>
  why: >                       # the evidence, with the source lines at tag 26.8.2
    <the mapping that gives these names, as File.java:line>
```

- `assets` lists every asset a correct CBOM reports at that site, so that a wrong name, a missing variant and an extra variant are each counted.
- `parameters` says how a parameter is known: fixed by the code, one of several possibilities, configured (with the option and its default), or none. This is what turns "no size" into a checked answer instead of a gap.
- Fields added while reviewing `keycloak-core` (2026-12-04): `for`, the algorithm key material is for, or its `possibilities` and the `runtime` value choosing; `material-type`, CycloneDX's type of key material; `chosen-at`, `part-of` and `contributes`, below; `uses`, below; `open`, what the review didn't trace yet; `copy-of`, for a component bundling another's class, e.g. `keycloak-admin-cli` bundling `keycloak-core`'s and `keycloak-common`'s: the entry is the other's, at the same class and line, except callers in `chosen-at` from components the bundle doesn't hold; `reported`, cryptid's assets at the site when the draft was made, in draft entries only.
- `expected-not-yet` entries record what only another input shows, e.g. TLS protocols from Keycloak's options' defaults (`needs: configuration`), a provider's default key size (`needs: jdk`). They're the acceptance tests of step 7.

### Values chosen by callers

Decided 2026-12-04. A helper whose algorithm a caller passes in, e.g. `HashUtils.hash(name, data)` calling `MessageDigest.getInstance(name)`, has one entry, at its API call, listing under `chosen-at` each caller's site with the assets it chooses there. cryptid reports such a value at the caller's line, which is what the score checks. Callers are found while reviewing the entry, in Keycloak's source, so that the candidates stay found by bytecode alone. Since 2026-12-10, the same holds for constants a parameter selects, e.g. `HMACProvider.getMAC(Algorithm)` mapping the caller's `Algorithm` to a JCA name: the entry's assets are at the callers choosing the parameter, each with what it chooses (`JWSBuilder.hmac256`'s HS256), and a caller reading it at runtime, e.g. from a token header, with every possibility. `HMACProvider:53`, `RSAProvider:57` and `JWTClientSecretCredentialsProvider:103` moved accordingly; `AsymmetricSignatureVerifierContext:63` already was so:

```yaml
- at: {class: org.keycloak.jose.jws.crypto.HashUtils, method: ..., line: 59}
  apis: [java.security.MessageDigest#getInstance(...)]
  chosen-at:
    - at: {class: org.keycloak.mdoc.MdocCredential, method: ..., line: 243}
      assets: [{name: SHA-256, primitive: hash}]
    - ...
```

### Calls on an object created elsewhere

Decided 2026-12-04. An object's assets are in the entry of the call creating it, e.g. AES-GCM at `DefaultCryptoProvider:148`'s `Cipher.getInstance("AES/GCM/NoPadding")`, with each parameter where the code fixes it, e.g. the tag length 128 at `AesGcmEncryptionProvider:92`'s `GCMParameterSpec`. The candidates that only act on it, `init` and specs passed to it, have entries saying `part-of` that entry, so that every candidate is accounted for and the object counted once; their own assets are only what's new there, e.g. the IV a spec carries.

### Factories

Decided 2026-12-06. In an API whose factory objects create the objects doing the cryptography, e.g. Bouncy Castle FIPS's `new FipsAES.KeyWrapOperatorFactory().createKeyWrapper(key, FipsAES.KW)`, the entry is at the call creating that object, `createKeyWrapper`, not the factory's constructor: it carries the whole choice (the factory's family, the parameters' mode, the key and the operation), and a factory created once and used at several calls, e.g. with `KW` at one and `KWP` at another, is that many uses, each with its own parameters, which is what a consumer reviewing or replacing them needs located. A JCA object is created with its whole name, `Cipher.getInstance("AESWrap")`, and a Bouncy Castle lightweight engine is the algorithm itself, `new AESWrapEngine()`, so both stay at their creating call. Five entries were moved accordingly: `FIPSAesKeyWrapAlgorithmProvider` 26 to 27 and 36 to 37, `BCFIPSEcdhEsAlgorithmProvider` 93 to 94, 130 to 131 and 164 to 165.

### Algorithms inside algorithms

Decided 2026-12-04. A signature's or MAC's digest is part of its asset, under `uses`, e.g. `RSA-PKCS1-1.5-SHA-256` with `uses: [SHA-256]` for `Signature.getInstance("SHA256withRSA")`, not an asset of its own: the code computes a signature, which hashes inside. cryptid reports the digest as a component of its own that the signature depends on; the score takes it as that `uses`, right if listed, extra if not. A digest the code computes itself, `MessageDigest.getInstance("SHA-256")`, has its own entry.

### Randomness

Decided 2026-12-04. A `SecureRandom` is a `drbg` asset. `new SecureRandom()` names no algorithm, the platform chooses (the JDK's `securerandom.source` and provider order; a FIPS provider's DRBG in FIPS mode), so the entry says the algorithm is configured, `needs: jdk`; cryptid reporting a `drbg` asset there without its algorithm counts as found. `SecureRandom.getInstance("SHA1PRNG")` names it.

### Key stores

Decided 2026-12-04. A key store is related crypto material, of CycloneDX's type `other`, as it has none for key stores: its format is what the code chooses (JKS, PKCS12, BCFKS), and its protection the platform's defaults, `needs: jdk`. Its keys are reported where they're used.

Reported since 2026-12-29, for `KeyStore.getInstance` and `KeyStore.Builder.newInstance`: an asset per format, in upper case as the JCA ignores a type's case, where the format is chosen, and one without a format, with its cause, where the code doesn't say it: the JDK's default type, configuration, or the file itself. The format is in CycloneDX's `format`. The score doesn't check it yet.

## How entries are made

Reviewing cryptid's own output invites confirming it. Two sources keep the review honest:

1. **Candidate sites found without cryptid's detection.** A per-call-site version of `src/test/scripts/CryptoApiRefs.java` (today it counts per class): every invocation of a JCA, JSSE or Bouncy Castle API in Keycloak's JARs, with its method and line from the class file. Every candidate is reviewed: a use gets an entry, whether cryptid reports it or not; a site that isn't one (the API called with a key it was given, a wrapper's internals) is listed as not a use, with why. That gives recall.
   Written 2026-12-04: `src/test/scripts/CryptoCallSites.java` reads the distribution's JARs of a group (Keycloak's: their classes under `org/keycloak/`, as `keycloak-admin-cli` bundles other libraries), and lists every invocation of a method of a class in `javax.crypto`, `javax.net.ssl`, `java.security` (not its access control, permissions, principals, certificates or exceptions) and Bouncy Castle, with its line, and whether the CBOM has an occurrence in that method at that line. On Keycloak 26.8.2: 2,340 invocations of 471 API methods. Most don't choose cryptography: they handle keys, certificates and ASN.1 (`Key.getEncoded`, `X500Name`, `ASN1InputStream`), or operate on an object made elsewhere (`doFinal`, `update`, `nextBytes`). An entry is for a site that chooses, an algorithm, a parameter or a key; an operation is evidence of the object it's on. The choosing sites, each reviewed:

   | Kind | Sites | At a line the CBOM reports |
   | --- | ---: | ---: |
   | JCA and JSSE `getInstance` | 126 | 70 |
   | key and parameter specs' constructors | 85 | 10 |
   | `init`, `initialize`, `initSign`, `initVerify`, `setParameter` | 52 | 0 |
   | Bouncy Castle's engines, digests, MACs, signers, generators, operator builders | 48 | 32 |
   | `SecureRandom` | 32 | 0 |
   | JSSE protocol and cipher-suite setters | 5 | 0 |

   The rule missed Bouncy Castle's FIPS API (`org.bouncycastle.crypto.fips`), whose operator factories choose by static fields, e.g. `FipsAES.KW`, `FipsRSA.WRAP_OAEP`: its 8 choosing sites in `keycloak-crypto-fips1402` were added by the review. The rule should cover the FIPS API's operator factories and parameter builders (`create*`, `with*` taking an algorithm). It also left out certificates, `java.security.cert`, and XML signatures, `javax.xml.crypto`: calls that verify or sign without naming an algorithm. Those were found by recording a running Keycloak, and added on 2026-12-29 from its source, reached or not.

   348 sites at 265 lines of 81 classes, 56 of them `keycloak-admin-cli`'s copies of Keycloak's classes. A site at a line the CBOM doesn't report isn't necessarily missed: an `init` is reported at the call creating its object, a `getInstance` given its name by a caller at the caller. The others stay in the list, unreviewed, as the context of the choosing sites. The review is more than the 99 sites cryptid reports reached, about 210 distinct sites without the copies.
2. **cryptid's CBOM as a draft.** For each candidate, the draft fills in what cryptid reports, and the review confirms or corrects it against Keycloak's source at tag 26.8.2. That gives identity and parameters.

Reachability is judged on a sample (open question 3): reasoning from the entry points to the site, recorded with the path; the other entries say `unknown`.

## Scope

- **Phase 1** (decided 2026-12-03): Keycloak's own JARs, every candidate site. Today cryptid reports 210 reached occurrences there, at 99 sites in 64 files of 11 artifacts (`keycloak-core` 66, `keycloak-services` 48, `keycloak-crypto-default` 27, `keycloak-saml-core` 24, ...); the candidates will be more, as they include what cryptid misses and what isn't reached. Estimate: one to two days of review, measured again with the candidates: 265 lines, about 210 distinct sites without `keycloak-admin-cli`'s copies, so two to three days.
- **Phase 2:** (one entry so far, Liquibase's TLS connection, from the recording) a sample of the dependencies: the reached occurrences (396 today, 315 in libraries other than Bouncy Castle and 81 in Bouncy Castle), and a random sample of the not reached, stratified by artifact. Bouncy Castle describing itself (2,410 occurrences) is sampled, not reviewed in full.
- **Phase 3:** the `expected-not-yet` entries for the distribution: options' defaults that choose cryptography, the image's JDK and `java.security`.

## Progress

| Artifact | Sites | Reviewed | Found by cryptid |
| --- | ---: | ---: | --- |
| `keycloak-core` | 42 | 42 (2026-12-04) | about 42 of 63 expected assets: misses are Ed448 (curve through `KeyWrapper`), JWE's HMACs (overriding dispatch), the algorithms `HashUtils.hash`'s callers choose, public keys from JWKs (ML-DSA, EdDSA, EC curves), `SecureRandom`, IVs; extras at `JWTClientSecretCredentialsProvider` (AES and RSA-PSS names as client secrets) and an algorithm "HMACSHA2", a key's label |
| `keycloak-crypto-default` | 40 | 40 (2026-12-04) | about 28 of 49: misses are key stores (JKS, PKCS12, BCFKS), the signature fallback through the crypto provider (10 variants at `AsymmetricSignatureVerifierContext:63`), certificates signed with Ed25519 and Ed448, OCSP's SHA-1 certificate ID and response signature, `DerUtils`' RSA and EC private keys (a constant array), `SecureRandom`; parameters not stated: AES key wrap and content keys' sizes, the ephemeral ECDH-ES key's curve, GCM's tag length, `DockerComposeCertsDirectory`'s RSA-2048 (a generator through the `CryptoProvider` interface); names off the registry's: AES key wrap reported `AES` (`AES-KW`), `RSA` for `RSA-PKCS1-1.5`; a public key reported as a secret key (`DerUtils:75`) |
| `keycloak-services` | 35 | 35 (2026-12-04) | about 18 of 27: misses are the generated EC, ECDH and EdDSA keys' public keys (the private ones are found, without their configured curves), key stores (the realm's JKS, the vault's PKCS12), `ClientMacSignatureVerifierContext`'s client-secret HMAC key, `SecureRandom`; the client assertion's HMAC key reported as an algorithm `HS256`, a JWS name |
| `keycloak-crypto-fips1402` | 37 + 8 | 45 (2026-12-05) | about 12 of 34: Bouncy Castle's FIPS API isn't covered at all, AES key wraps, ECDH, Concat KDF and the three RSA key wraps (FipsAES, FipsEC, FipsKDF, FipsRSA; 8 sites the candidates' rule didn't list, added by the review, `found-by: review`); misses also the FIPS provider's named DRBG (`DEFAULT`) and `getInstanceStrong`, OCSP, Ed25519 and Ed448 certificates, a key store; the JCA calls mirroring `keycloak-crypto-default`'s are found as there |
| `keycloak-admin-cli` | 55 | 55 (2026-12-05) | copies of `keycloak-core`'s and `keycloak-common`'s classes (`copy-of`), as those |
| `keycloak-common`, `-saml-core`, `-saml-core-public`, `-server-spi-private`, `-server-spi`, `-model-infinispan`, `-model-jpa`, `-ldap-federation` | 56 | 56 (2026-12-05) | about 28 of 48: misses are JWK certificate thumbprints (SHA-1, SHA-256 through `PemUtils`), the realm's generated HMAC and AES keys (`KeyUtils.loadSecretKey`), the configured OTP algorithms (HMAC-SHA-256, -512), SAML's assertion encryption key (AES, 256 bits by default), Ed448 and configured EC curves for generated keys, a key store, `SecureRandom` at 9 sites; JGroups' TLSv1.3 not stated; an OTP key's label `RAW` reported as an algorithm; SAML's signature enum, PBKDF2's variants and the DSA and RSA keys from XML right |

Phase 1 finished on 2026-12-05: 273 entries, all reviewed. Counted by hand over the creating sites of the original components (not `keycloak-admin-cli`'s copies), cryptid reports about 128 of 221 expected assets, 58%. The misses, by cause, in the order of how many assets each hides:

1. `SecureRandom`, never reported: about 30 sites;
2. values not followed: a field of `KeyWrapper` (Ed448), ~~constant arrays (`DerUtils`)~~ (2026-12-06), calls through an interface (`CryptoProvider`, the signature fallback), overriding dispatch (JWE's HMACs), helpers' callers (`HashUtils`, `PemUtils`, `KeyUtils.loadSecretKey`), configured values (OTP algorithms, curves, key sizes);
3. APIs without specs: Bouncy Castle's FIPS API, key stores, OCSP's builders, certificates signed by name from a key;
4. key material not reported: ~~IVs~~ (reported since 2026-12-06), public keys decoded beside private ones;
5. parameters the code fixes but the CBOM doesn't state: key sizes per JWE algorithm, curves, GCM's tag length, TLSv1.3;
6. identity: JWS names (`HS256`) and key labels (`RAW`, `HMACSHA2`) reported as algorithms, `AES` for `AES-KW`, `RSA` for `RSA-PKCS1-1.5`, public keys as secret keys.

## The test

Since 2026-12-05, `KeycloakEndToEndIT` scores the CBOM it generates against the reference (`ReferenceScore`), writes the score to `target/reference-score-keycloak-26.8.2.txt`, and fails when an expected asset the baseline (`src/test/resources/reference/keycloak-26.8.2.baseline.tsv`) records as found isn't any more; misses already recorded are reported, not failed on. `-Dreference.updateBaseline=true` rewrites the baseline, to record improvements. `ReferenceScoreTest` checks the rules on a small CBOM and reference.

Two more references are scored the same way: what a running Jenkins reaches (`jenkins-2.580.3.yaml`, by `JenkinsEndToEndIT`), and a random sample of the calls in Keycloak's dependencies (`keycloak-26.8.2-dependencies.yaml`), both from the [quality plan](quality-plan.md). A size or curve the code fixes is expected in the entry's `parameters`: a CBOM's name with it is as exact as one without, and whether the size is stated is scored apart. An entry with `reached: false` is code that never runs in the distribution as shipped, whatever a user could add to it; the CBOM marking it reached is reported.

How an expected asset is matched with the CBOM's at its site (component, class, method and line; a `chosen-at` caller's component, class and line):

- an algorithm is **found** when the CBOM has an algorithm there with the same primitive and the same family, the name's first part, e.g. `AES` for `AES-KW`, the primitive ignored for key generation, which a generator doesn't say; **exact** when the name is the same too;
- key material is found by its material type, and exact when for the expected algorithm; a key for a family generic for it, e.g. `EdDSA` for Ed25519, or for another algorithm, is found but not exact;
- a protocol by its name;
- what an expected asset `uses`, or the algorithm key material is `for`, also nested, e.g. the SHA-1 of PBKDF2-HMAC-SHA-1, is part of it, not an extra; anything else the CBOM reports at a reviewed site is an **extra**;
- a `copy-of` entry is scored as the other's at its own component, with only the callers in the same component.

The score per component and in total: recall (found of expected), exact identity (exact of found), precision (found of found and extras). Parameters (`parameters`, `contributes`) aren't scored yet. Reachability is where it's known: at a site or caller `reached: true` where an expected asset is found, the CBOM should mark one of those reached.

The first score, 2026-12-05, cryptid at `main` with the reference's 273 entries:

| | Expected | Found | Exact | Extra |
| --- | ---: | ---: | ---: | ---: |
| `keycloak-core` | 78 | 50 | 49 | 9 |
| `keycloak-admin-cli` (copies) | 69 | 49 | 48 | 1 |
| `keycloak-services` | 43 | 29 | 25 | 1 |
| `keycloak-crypto-fips1402` | 34 | 12 | 11 | 0 |
| `keycloak-crypto-default` | 31 | 22 | 15 | 0 |
| the eight others | 50 | 36 | 35 | 1 |
| **total** | **305** | **198** | **183** | **12** |

Recall 64.9%, exact identity 92.4% of found, precision 94.3%.

| Date | Change | Found of 305 | Recall | Exact | Precision |
| --- | --- | ---: | ---: | ---: | ---: |
| 2026-12-05 | first score | 198 | 64.9% | 92.4% | 94.3% |
| 2026-12-05 | random generators (`SecureRandom`) | 227 | 74.4% | 93.4% | 95.0% | Higher than the hand count after the review (about 58%): the score counts `keycloak-admin-cli`'s copies and each caller of a helper separately. Writing the scorer corrected the reference: three callers' classes are nested ones (`DPoPUtil$DPoPReplayCheck`, `ClientIdentifier$1`, `AbstractX509ClientCertificateAuthenticator$UserIdentityExtractorBuilder`), found by checking every `chosen-at` line against the class files' line tables; `HashUtils.hash`'s callers were incomplete (12 now); key pair generators' keys and PBKDF2's derived keys were missing; Ed25519 and Ed448 use SHA-512 and SHAKE256 (RFC 8032).
| 2026-12-06 | objects to callers in other JARs | 227 | 74.4% | 93.8% | 95.0% | the provider ciphers' functions, `JWKParser`'s EC key a public key: exact, not more found; the GCM tag length and IVs reached, but IVs weren't assets |
| 2026-12-06 | IVs as assets | 235 | 77.0% | 94.0% | 95.1% | the 8 IVs of the JWE encryption providers, without a size: their bytes are the caller's |
| 2026-12-06 | constant array elements | 237 | 77.7% | 94.1% | 95.2% | `DerUtils:92`'s RSA and EC private keys, tried in a loop over `new String[] {"RSA", "EC"}` |
| 2026-12-06 | Bouncy Castle FIPS API, static fields by owner | 241 | 79.0% | 92.5% | 95.3% | the four AES key wraps, named `AES` where the reference says `AES-KW`; the five FIPS entries moved to the creating call first (see *Factories*) |
| 2026-12-06 | fields read on objects that give nothing | 243 | 79.7% | 92.2% | 95.3% | `FIPS1402Provider:95` and `:96`, the RSA key wraps' parameters each constructor call stores, read in `decodeCek` on a provider from a registry; PKCS#1 v1.5 named `RSA` where the reference says `RSA-PKCS1-1.5` |
| 2026-12-29 | XML signatures verified added to the reference, now 332 expected | 293 of 332 | 88.3% | 90.8% | 97.3% | the CBOM is the same: 88.8% of 330 before; 28 of 29 sites known to be reached are marked so |
| 2026-12-29 | certificates and CRLs verified, and Liquibase's TLS connection, added to the reference, now 348 expected | 293 of 348 | 84.2% | 90.8% | 97.3% | the CBOM is the same; the 16 were all missed: 15 certificate checks, and A8 in the [roadmap](roadmap.md) |
| 2026-12-29 | two entries corrected from the source: where a thumbprint's digest and the client secret's key are chosen, now 350 expected | 298 of 350 | 85.1% | 90.9% | 97.4% | the CBOM is the same |
| 2026-12-29 | key stores reported; the callers choosing them listed at `KeystoreUtil:101` and `JavaKeystoreKeyProvider:143`, from the source, now 355 expected | 308 of 355 | 86.8% | 91.2% | 97.5% | 302 of 350, 86.3%, before the callers were listed. Missed: `VertxHttpClientFactory:177` and `DefaultHttpClientFactory:252`, whose file names are chosen there, but reported at `KeystoreUtil:96`, which passes no type. The recording shows `FileTruststoreProviderFactory:105` running, which the CBOM doesn't mark reached |
| 2026-12-29 | certificates and CRLs verified reported: `Certificate.verify`, `X509CRL.verify`, `CertPathValidator.validate`, `CertPathBuilder.build` | 323 of 355 | 91.0% | 91.6% | 97.6% | all 15 found, as `unknown` signatures verified: the algorithm is the certificate's. A certificate's own `verify` passing the call on to another is no use of its own |

## Open questions

1. ~~**Phase 1's scope**~~: Keycloak's own JARs only (decided 2026-12-03); the dependencies are sampled in phase 2.
2. ~~**Runtime choices**~~ (decided 2026-12-04): a site whose algorithm is chosen at runtime, e.g. per realm (JWS signing), lists the possibilities its code maps to, each an expected asset. The default a new realm gets (RS256) is decided elsewhere in Keycloak's code: it's an `expected-not-yet` entry with `needs: configuration` (roadmap step 7.7), so it doesn't count against today's recall.
3. ~~**Reachability's ground truth**~~ (decided 2026-12-04): spot-checked on a sample, e.g. 20 sites cryptid reports reached and 20 it reports not reached, each judged by reasoning from the entry points with the path recorded; other entries say `reached: unknown`. Since 2026-12-29, an entry or a caller is `reached: true` when a recording of the running server has its line on a stack ([quality plan](quality-plan.md#the-reference-updated-from-the-recording)). If the sample shows systematic errors, it's widened. Phase 1's review goes to recall, identity and parameters.
4. ~~**Where the reference lives**~~ (decided 2026-12-04): in this repository, beside the test scoring against it, while its format changes in phase 1; moved to a repository of its own, if scoring other generators becomes a goal, once the format has settled.

The distribution is judged as shipped (decided 2026-12-29): whoever adds libraries to it generates a CBOM of the result. `keycloak-crypto-fips1402` is entered only through its `FIPS1402Provider`, a service whose constructor needs Bouncy Castle's FIPS provider, which no JAR of the ZIP has, so its 46 entries are `reached: false`.
