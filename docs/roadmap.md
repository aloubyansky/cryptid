# Roadmap

The single list of what's next, in order, written 2026-11-26. It draws on the [foundation review](foundation.md), the [design review](design-review.md), the [detection redesign](detection-redesign.md), the [reachability design](reachability-design.md), the [coverage gaps](coverage-gaps.md) and [certificates](certificates.md). Those stay as design records, with their reasoning and measurements. Status is kept here.

Each step is checked the usual way: `FixtureConformanceTest`, `PipelineEquivalenceTest`, `ReproducibilityIT`, `SampleSbomIT`, `KeycloakEndToEndIT`, `JenkinsEndToEndIT`, `WildFlyEndToEndIT`, and a per-occurrence comparison of the Keycloak 26.8.2, Jenkins 2.580.3 and WildFly 42.0.1.Final CBOMs, with each difference reviewed. Jenkins is the second benchmark since 2026-11-30: its WAR's SBOM, generated from what ships with the dependency graph and bundled JARs nested, a different stack (Stapler, Spring Security, Apache MINA SSHD, its own secrets), and Bouncy Castle bundled and relocated in its CLI.

WildFly EE 42.0.1.Final is the third since 2026-12-03: an application server with no application deployed, its SBOM's dependency graph JBoss Modules', Elytron its security layer, and the server's `main` supplied as an entry point. Its SBOM is provisioned from WildFly's channel by `src/test/wildfly-provisioning`; what cryptid reports on it and misses, in six groups, is in [wildfly-benchmark.md](wildfly-benchmark.md).

### Time budget (2026-11-30)

Each step also reports the time of the Keycloak 26.8.2 SBOM, `--threads` default, on the same machine: a first run from an empty work directory, and a run with `--rescan` over a work directory whose providers' registrations are kept. A step that adds more than 10% to either says why in its commit and docs, and is agreed before it merges; a step that only adds time without changing the CBOM doesn't merge.

| At | First run | Registrations kept | Detection | Note |
| --- | ---: | ---: | ---: | --- |
| `7b9dd75` (2026-11-29) | 25–27 s | – | 11.8 s | before fields per object and provider resolution |
| `45587bf` (2026-11-30) | 44–45 s | 33 s | 17.5 s | +6 s in detection from fields per object (6,724 caller methods interpreted instead of 3,800); +11.8 s reading 20 providers' registrations, whole JARs, on a first run |
| performance step 1 (2026-11-30) | 35.6–35.8 s | 33–34 s | 17.7 s | registrations read from the methods registering, their callers and what their values depend on, not whole JARs or packages: 2.7 s instead of 11.8, the same registrations and CBOM |
| performance step 2 (2026-11-30) | 31.3–31.6 s | 30–31 s | 14.8–16.1 s | one walk over each JAR's instructions finds the candidate methods and the provider installs, which took two more (9% of the run's samples); the same CBOM |
| spec index (2026-12-05) | 25.4–26.9 s | – | 9.7–10.7 s | measured on the release-derived SBOM (477 JARs), after `SecureRandom`: 26.9–28.4 s and 12.1–12.6 s before. A profile (JFR) put detection proper (object graph, events, modeling, collection) at 1–2% of the CPU samples and spec matching at 5.5%: every call was checked against every spec of its name (212 for a one-argument constructor), with a list copied and sorted per call. Specs are indexed by name, then owner; the same CBOM. The rest of the samples: parsing class files 22%, interpreting 15%, choosing candidates 14%, callers' questions 7%, providers' registrations 5%, reachability 3% |

Jenkins 2.580.3, with repo.jenkins-ci.org added to the resolver: a first run takes 16 s (2026-11-30, `db26cba`).

WildFly EE 42.0.1.Final, with JBoss' and Shibboleth's repositories added: a first run takes 16–20 s (2026-12-03, `4d93d68`).

Target of the performance step that follows: a first run back under 35 s, and detection's cost per question about callers understood. *Met on 2026-11-30.* A profile of what's left: parsing class files (`Analyzer.addClass`, 21% of samples; phase A parses every JAR for the call graph and phase B again for interpreting), interpreting (15%), the call graph's facts (7%); the questions about callers that fields per object ask (`DemandCallIndex.interpret`) are 5.5%, which is what detection still costs over `7b9dd75`. Parsing once for both phases belongs with step 6 (stability and caching).

## Done

- **Design review**: reproducible results (F1), the metadata version (F2), analyzing once (F3), object flow across methods (F7). Of F6, `CryptoCallGraph` is removed and `com.ibm:rules` is gone.
- **Detection redesign**: steps 1 to 4 and 6. Specs as data, hand-maintained since 2026-11-09. The object graph within and across methods. Our own detection tree and model builder. No SonarSource class and no rule engine at runtime.
- **Coverage gaps fixed**: constants returned by methods, assets merged by content, XML encryption, Bouncy Castle's content signers and JCA names, Argon2, fields set from constructor parameters.
- **Reachability step 1**: the call graph across all JARs (`CallGraph`, `Hierarchy`), method references to crypto APIs detected, dispatch to the most specific default method.
- **Decided non-goals**: certificates (2026-11-10); deployment and runtime scanning.
- **No depth limits in the analysis** (2026-11-28). Objects are followed through any number of calls, values up any number of callers, and event trees to any depth. Cycles end the walk instead of a count: a call site already on the path isn't entered again, and a method and parameter set isn't climbed twice. Before this, Keycloak used 5 of the 6 caller hops allowed (22 occurrences lost at 4, 67 at 3, 695 at 1), so one more wrapper anywhere would have dropped findings silently. Object flow needed only 1 hop on Keycloak (21 occurrences lost at 0). Keycloak's CBOM is identical without the limits, at the same time and memory. `resolvesValuesPassedDownManyWrappers` (8 wrappers across JARs) and `followsObjectsThroughManyHelpers` (6 helpers) failed with the old limits.

## Next

### Sequence (reviewed 2026-11-29)

The order from here. The sections below keep their detail and history; this list says what comes first.

1. **Merge the heap abstraction** (3b, `heap-abstraction` branch): fields per object, maps by contract, the `w3c-xml-encryption` table read from xmlsec, dispatch by allocated class, factories, reads on the receiver through the callers' objects. Against `main`: 348 occurrences and 75 assets of xmlsec's catalog fewer, nothing else; all of `HeapPrecisionTest` precise. Callbacks only the JDK calls keep the earlier answer until step 3.
2. ~~**Arrays and varargs, constant contents only.**~~ Folded into step 3 (2026-11-29): the two Keycloak misses it was for aren't uses (`SAMLEncryptionAlgorithms`' URIs never reach a crypto API; `SHAPasswordEncoder` is never constructed), so what's left is registration reading's recall, measured there.
3. **Provider resolution** (3b, approach 5), on the `provider-resolution` branch; findings in [provider-resolution.md](provider-resolution.md). 3.1 and 3.4 read registrations: Bouncy Castle's at the research recall, the JDK's at 100% of services (2026-11-29). 3.3, first cut, option A (2026-11-29): the JDK-callback exception's occurrences reported only where a reached use resolves to their class; on Keycloak 22 of 398 stay, assets 650 to 525, nothing else changed. Registrations cached by JAR content (2026-11-29): resolution 0.45 s instead of 6.3 s. The installs the reached code makes read (2026-11-29): the JDK's providers serve first unless one inserts; Keycloak inserts (FIPS mode), so its CBOM is unchanged.
   1. registrations read in the pipeline, as a table per run and per copy of the provider class, cached by JAR content; their recall measured against the providers' own tables, and array and collection contents added where that shows they pay;
   2. a provider order for `getInstance` without a provider argument, decided 2026-11-29:
      - an explicit provider argument, a name or a `Provider` object: that provider;
      - otherwise the order of the selected JDK's `java.security`, with the properties of `--java-security <file>` overriding it as the JDK's `-Djava.security.properties=<file>` does (not the `==` form), then the installs the reached code makes: `Security.addProvider` appends, `insertProviderAt` with a constant position inserts. The first provider registering the name serves the use;
      - where reached code sets up conflicting orders, e.g. Keycloak's default crypto appending Bouncy Castle and its FIPS mode inserting BC-FIPS first, both reached since configuration picks one, or a position isn't constant: every candidate that could serve the name;
      - the JDK: the one cryptid runs on, or `--jdk <version or path>`: a version must be the running JDK's, a path an existing JDK home, read through its runtime image (`jrt:/` with `java.home`), never run; anything else is an error. The CBOM's metadata records which JDK's providers were used. A provider `java.security` lists that isn't the JDK's resolves to the analyzed artifact with its class, with a warning if none has it. A `java.security` edited at deployment is visible only through `--java-security`;
   3. a use linked to the SPI class serving it, its provisions resolved through that class's constructor, so that only the provisions reached uses resolve to are reported; the JDK-callback exception of step 1 goes;
   4. the JDK's providers, read from `jrt:/`: registrations through `Provider.Service` and `putService` as well as `put`. Done before 3.3, which needs them: the JDK's providers serve first for the names they share with Bouncy Castle when it's appended.
4. **Values merged across branches** (backlog): control flow, then bounded path sensitivity. Wrong results in webauthn4j's PSS and DESede sizes, and the PSS aliases that kept `bc-signature-aliases` hand-maintained. Done in the order 1, 3, 2 (decided 2026-11-30): 3 retires a table kept by hand; 2's only known case is one method of Bouncy Castle.
   1. ~~Alternative calls on exclusive branches~~ (2026-11-29): one finding each; webauthn4j's PSS fixed, NTLM's RC4 encrypt and decrypt apart. See the design review's backlog.
   2. Values set together in each branch, kept correlated (Bouncy Castle's `OpenSSHPrivateKeyUtil`: DESede reported with AES's sizes): path sensitivity, bounded. Deferred after Jenkins' entry points, 3.7 (decided 2026-12-01), on this count of findings with a choice among constants:
      - Keycloak 68 in 49 methods, Jenkins 9 in 9. Most are one independent choice, e.g. a name among several, right as they are; none is wrong in Jenkins.
      - Wrong, two methods: `OpenSSHPrivateKeyUtil` (DESede at 128 and 256 bits besides 192), and elytron's `SelfSignedX509CertificateAndSigningKey$Builder.build`, which reports DSA-−1 and DSA-256 besides DSA-2048: `keySize == -1` is replaced, and 256 is for `"EC"` only. That one needs fields read in the method, `int` comparisons, and narrowing to the constant an `equals` test passes on.
      - Over the 16 variants, so merged into one finding instead of one per branch: `PEMUtilities.crypt` (2,000 combinations), `CipherFactory.createCipher` (125), RSA `CipherSpi.engineInit` (32), elytron's `PasswordBasedEncryptionUtil$Builder.createAndInitCipher` (48). Correlated values would likely bring them under the bound; whether the merged findings report wrong assets isn't checked.
   3. ~~Conditions on parameters in registration reading~~ (2026-11-30): `addPSSSignature`'s `if (mgf.equals("MGF1"))` is read, and with the aliases unambiguous `bc-signature-aliases` is gone: specs say `registered: Signature`, and a name the model doesn't read takes another name of its service, as the providers in the SBOM and the JDK register them. Keycloak's CBOM unchanged. See [provider resolution](provider-resolution.md).
5. **The CBOM's links:** dependencies per occurrence (backlog), services (3.4), then the encoding review (3.5). Dependencies per occurrence first, decided 2026-12-01: services link endpoints to the assets they reach, and through a union of dependencies they'd claim every algorithm an asset has anywhere.
   1. ~~CycloneDX 1.7.~~ Done 2026-12-01: the CBOM is written as 1.7, its content unchanged on both benchmarks, valid against the 1.7 schema, which the end-to-end tests now check. 1.7 links key material, protocols and certificates to the assets they're for with `relatedCryptographicAssets` (1.6's single `algorithmRef` deprecated), and adds `algorithmFamily` and `ellipticCurve` from CycloneDX's registry, and `isExternal` for components the environment provides, e.g. the JDK's providers. Neither version has links on occurrences.
   2. Adopt what of 1.7 fits, before dependencies per occurrence (decided 2026-12-01), each step leaving the CBOM valid against the 1.7 schema:
      1. ~~`ellipticCurve`~~ (2026-12-01): a curve gets the identifier of CycloneDX's registry (`cryptography-defs.schema.json`, as the CycloneDX library ships it with the schema) whose name, after its group, is the curve's, e.g. `secg/secp256r1`; a curve the registry hasn't keeps the name in `curve`, which 1.7 deprecates. Keycloak: 6 of 11 curves, Jenkins: 4 of 4; Keycloak's `Edwards25519` and `Edwards448` stay, as the registry calls those curves `Ed25519` and `Ed448`.
      2. ~~`algorithmFamily`~~ (2026-12-01): from the registry's families and their variants' naming patterns, in `cryptography-defs.json`, copied from CycloneDX's specification repository (`src/main/resources/cyclonedx`, with its commit); only the families the CycloneDX library's schema accepts are written (93 of the registry's 99). An algorithm's family is the one of its name, ignoring case, else the one whose variants' patterns match the name; where several match, as RSASSA-PKCS1's and RSAES-PKCS1's both match `RSA-PKCS1-1.5`, the variants of the algorithm's primitive decide. Keycloak: 298 of 500 algorithms, Jenkins: 67 of 85; the others are names no pattern matches, e.g. `DESede-CBC` (the registry's `3DES`), `ARIA` without a key size, and Bouncy Castle's algorithms the registry hasn't, e.g. Kalyna. The patterns showed a primitive to check: `FFDH-3072` is `pke` in our model, FFDH `key-agree` in the registry;
      3. ~~`relatedCryptographicAssets`~~ (2026-12-01): key material lists the assets it's for, typed `algorithm` or as the material, e.g. `publicKey`, instead of in `dependsOn`, as CycloneDX's CBOM guide models keys (its example links a key by `algorithmRef` only, and it prefers the crypto model's own fields to classic dependencies within it); the deprecated `algorithmRef` isn't written. Algorithms using others keep `dependsOn`, which has no 1.7 alternative (Keycloak: 204 between algorithms, 12 from algorithms to key material). Keycloak: 83 links from 11 keys, all to algorithms, `secret-key`'s 51 among them until dependencies are per occurrence; salts, IVs and nonces link to nothing, and protocols neither, as no cipher suites are detected;
      4. ~~the `key-wrap` primitive~~ (2026-12-01): sonar-cryptography's output, written before 1.7, makes its model's key wraps `other`; the collector, which has the finding's model nodes, makes the components of the key wraps' names `key-wrap`. Keycloak: 14 assets, e.g. `AES` in Bouncy Castle's wrap engines (34 occurrences), ARIA, CAMELLIA, Kalyna, SEED, GOST28147. Still `other`: `AESKWP`, a JCA name (`Cipher.getInstance("AESKWP")` in Bouncy Castle's `BcFKSKeyStoreSpi`) the model doesn't read as a key wrap, in both benchmarks;
      5. ~~The JDK in `metadata`~~ (2026-12-01): `cryptid:providers:jdk` names the JDK whose providers resolution consulted, its vendor and version from its `release` file, e.g. `Oracle Corporation 21.0.2+13-58`; Jenkins has it, Keycloak not, as its FIPS mode inserts a provider first. The JDK as a component with `isExternal`, `provides` the assets at the uses its providers serve, moves to 5.3 (decided 2026-12-01): it needs provider resolution's answer per use, and 5.3 makes links per occurrence;
      6. ~~Our names and primitives against the registry~~ (measured 2026-12-01). Keycloak's 336 distinct algorithm assets (name and primitive), Jenkins' 64:
         - match a variant's naming pattern: 191 (Jenkins 48); are a family's name only, e.g. `AES`, `Serpent`: 12 (4); a family's name in another case: `Camellia` (`CAMELLIA`), `SCRYPT`;
         - of a family the registry has, named off its patterns, 38 (1): without the key size its patterns require (`ARIA-CBC`, `CAMELLIA-GCM`, `Serpent-CBC`, `Twofish-CBC`, `BLAKE2b`), named otherwise (`DESede…` for `3DES`, `HMACSHA2`, `PBKDF2with8BIT`, `GOSTR341012` and other GOST names, `ZUC-128`), and `AESKWP`;
         - of no family the registry has, or named otherwise, 93 (10): mostly Bouncy Castle's algorithms the registry doesn't list (Kalyna, Haraka, NOEKEON, Threefish, VMPC…), Bouncy Castle's JCA names (`PBEWithSHAAnd3-KeyTripleDES-CBC`, `SHA256withRSAandMGF1`), and generic names (`RSA`, `RSA-2048`, `EC`, `SHA3`, `MGF1`, `SHAKE`, `unknown`);
         - primitives that differ from those of the variants a name matches, 28 (2). Corrected (2026-12-01): an `other` or `unknown` primitive takes the one the registry's matching variants agree on (`PBKDF2` and `SCRYPT` `kdf`, the MTC `ECDSA-P256-SHA256` and `-P384-SHA384` `signature`, a stray `SM4` and `Serpent` `block-cipher`, merged into the assets they belong with), and a node gets the kind its API gives where its class has it (DH from `KeyAgreement` `key-agree`); what's left is noted in step 7 below. Most are the registry's patterns having fewer primitives than the uses: `CAST5-GCM` is `ae`, DES and RC2 as MACs are `mac`, GOST28147 and RC2 as key wraps are `key-wrap`. To check in our model: `FFDH` and `FFDH-3072` `pke` (registry `key-agree`), `ECDSA-P256-SHA256` and `-P384-SHA384` `other` (`signature`), `PBKDF2` `other` (`kdf`), `SM4` `other` (`block-cipher`), `Poly1305` `hash` (`mac`), `LMS` `hash` (`signature`).
   3. Dependencies per occurrence, by splitting assets by what they depend on (proposed, to decide; the limitation and the options are written up for the CycloneDX CBOM community in [cyclonedx-occurrence-links.md](cyclonedx-occurrence-links.md)), with the JDK as an external component providing what its providers serve: an asset's identity becomes its name, properties and dependencies, key material linking its algorithms through `relatedCryptographicAssets`, and `dependsOn` kept. Keycloak, measured: 523 assets to 656, 301 links to 362; the generic `secret-key`, 142 occurrences on 53 algorithms today, becomes 39 components, and 124 of its occurrences have one algorithm.
      Key material is done (sub-item 1, approved 2026-12-01); splitting algorithms by what they depend on and the JDK as a component remain to decide.
      1. ~~Key material~~ (2026-12-01): a key is its algorithm's, as CycloneDX's key example (`CBOM/Key` in CycloneDX's bom-examples) models it: the algorithm is in the material's properties, so keys of equal type and size for two algorithms are two assets, each with one `relatedCryptographicAssets` link to it, named by type and algorithm, e.g. `secret-key@RSA-2048` (decided 2026-12-02, not the example's bare `RSA-2048`, which a key would share with its algorithm and a public key with its private key; the reasoning is in the README's "Names of key material"). Material for no algorithm keeps its name with the bom-ref, e.g. `salt@<bom-ref>`. sonar-cryptography's output may hold one key as several components of a finding, one per algorithm: a key pair generator for `EC` initialized with a curve is a key for `EC` and one for `EC-secp256r1`; when one algorithm's name extends all the others', they're one key, for it (the micro project, and once in Keycloak, `EC-secp384r1`), else each keeps its own. Algorithms unchanged on both benchmarks. Keycloak: 21 material components to 93, 83 for one algorithm each and 10 salts, IVs and nonces for none, where one `secret-key` linked 51 algorithms; Jenkins: 6 to 42, where one linked 27. Occurrences grow (Keycloak 337 to 419, Jenkins 96 to 159), as a call giving keys for several algorithms is an occurrence of each: within a finding, the union moves from one key's links to the number of keys. Occurrence counts of key material before and after aren't comparable; the README says so with the numbers ("Names of key material"). A kept key brings its algorithm along when `addAssets` filters occurrences, as a cipher suite does, with only the algorithm's kept occurrences, possibly none: to remember for a reached-only view, where such an algorithm is there only as a link's target (neither benchmark has one today). Found by BF-CBOM's Java micro project (SEG-UNIBE/BF-CBOM, `experiments/corpus/micro`), a generated ground truth of 14 crypto uses and 8 decoys: cryptid finds the 14 on their lines and reports nothing on the decoys, and merged the EC and Ed25519 keys, AES-256's and PBKDF2's, and 3DES's and HMAC's.
      2. ~~Key types from the API giving the key~~ (2026-12-02): a key pair generator's keys are a `public-key` and a `private-key` of the algorithm, not a `secret-key` (micro project: RSA, EC and Ed25519). The specs' `KeyContext` makes one untyped key, which sonar-cryptography's output writes as a secret key; a spec's `keys` (decided 2026-12-02: the key types are the API's contract, so specs, not code or discovery) names the keys the created object gives, and the assembler makes an untyped key one node per key: `KeyPairGenerator#getInstance` and Bouncy Castle's `RSAKeyPairGenerator` give `[public-key, private-key]`, e.g. `public-key@RSA-2048` and `private-key@RSA-2048`, each with the call as an occurrence. Algorithms unchanged on both benchmarks, with their occurrences. Keycloak: assets 596 to 608, occurrences 3,694 to 3,727; key material 93 components to 105, 419 occurrences to 452; public keys 5 to 15, private keys 5 to 14, secret keys 73 to 66. Jenkins: assets 129 to 138, occurrences 584 to 596; key material 42 components to 51, 159 occurrences to 171; public keys 3 to 9, private keys 1 to 8, secret keys 38 to 34. The secret keys that remain at a key pair generator's algorithm are other APIs' keys, e.g. `KeyAgreement.generateSecret`'s FFDH-3072 in JGroups. Next, with the same field: other APIs the specs give a `KeyContext` and whose keys are typed, `ECPrivateKeySpec`, `DSAPrivateKeySpec` and `DHPrivateKeySpec` `private-key`, and `KeyFactory#getInstance`, today a `secret-key` though it serves only asymmetric keys; `KeyGenerator` is a `secret-key` already, as an untyped key comes out. Before those: `keys` is read from the root event's spec only, and replaces only untyped keys at the top of its nodes, which holds for the key pair generators, roots with a top-level key; a key-giving API detected as a child event, or a key nested under another node, stays untyped, so check where KeyFactory's and the key specs' keys sit first.
      3. Sizes the CBOM states without the code giving them (found by the micro project; started 2026-12-02), in two parts:
         1. ~~Defaults stated as found~~ (2026-12-02, option 1 of three, decided 2026-12-02: drop, rather than keep with a marker, which would leave the name and `parameterSetIdentifier` wrong for every reader not knowing it): sonar-cryptography's enricher adds a key length, marked `ENRICHED`, to any JCA AES (128), DES (56), DSA (2048), DH (3072) and RSA (2048) without one, whatever the API, though a cipher's size is its key's and a generator's default its provider's, and changes with the JDK; and the model classes fix some ciphers' block sizes, marked `DEFAULT` (AES 128, DESede and CAST5 64, Serpent and Twofish 128, SHACAL-2 256…), which the output writes as the `parameterSetIdentifier` of an algorithm without a key length (the micro project's 3DES 64). `CryptoAssetModeler.withoutAssumedSizes` takes both out after enriching, whose OIDs don't depend on them; block sizes the code gives stay. Keycloak: assets 608, occurrences 3,727, unchanged in number; `RSA-2048` 63 occurrences to 1 (Bouncy Castle's own generator), `AES-128` 39 to 5, `AES-128-GCM` 6 to 0, `DSA-2048` 11 to 1, `FFDH-3072` 2 to 0, and their keys, e.g. `private-key@RSA-2048` 27 to 0; algorithms with a `parameterSetIdentifier` 241 of 500 to 156; no other size appears, so no size found was hidden under a default; `AES-CFB` and `AES-OFB` are two assets each, one with a feedback size the code gives, one with none, which the fixed block size had merged. Jenkins: assets 138 to 137, occurrences 596; `RSA-2048` 16 to 1, `AES-128` 22 to 0, `FFDH-3072` 5 to 0; `parameterSetIdentifier` 39 of 86 algorithms to 17 of 85. `KeycloakEndToEndIT`'s `RSA-2048` at `KeyUtils` was a default (the size is `KeyUtils`' parameter) and is `RSA` now; Jenkins' `CryptoConfidentialKey` is `AES-CBC-PKCS5`, its 128 bits the key's. Ten of sonar-cryptography's fixtures expect the defaults (`AES-128-ECB-PKCS5`, `DSA-2048-SHA-384`, `RSA-2048`, `FFDH-3072`) and differ from the baseline since.
         2. ~~The size reached through the key~~ (2026-12-03): a cipher's size is its key's, which translation takes from the key linked to `Cipher.init`; three things kept keys from being linked or sized:
            - `KeyGenerator#generateKey()` had no spec, so the key didn't lead to its generator; its spec says `returnsReceiver`, the key standing for the generator's calls (`getInstance`, `init(256)`) where it's linked (decided 2026-12-03: a field of its own for a product comes with the products `returnsReceiver` can't state, a key pair's `getPublic()`/`getPrivate()`, each one of the generator's keys; checked the same day, `SecretKeyFactory.generateSecret`'s key needs nothing: the call has a spec, creates the key and links its `PBEKeySpec`, so a cipher given it has the spec's length, e.g. `AES-256-GCM` (`aFactorysSecretHasItsSpecsSize`));
            - `SecretKeySpec(byte[], int, int, String)` had no spec (Jenkins' `CryptoConfidentialKey`, Keycloak's `SQLServerCertificateUtils`); its length is the key's size, in bytes;
            - the object graph followed objects into the methods they're passed to and out to the callers they're returned to, not from a call's result into the method returning it, so a key a helper creates (`init(mode, key())`) wasn't linked. It is now, where the callee returns one object (one origin or one parameter, and no parameter another method stored into a field it returns, e.g. a setter's, where the getter's own key would state a size the cipher may not have; a choice among several is one finding per object, as for an argument that may be several, since 2026-12-03, below), the call matches no spec (a specified call's result is what its spec says), and the result wasn't reached coming out of that callee (its other objects are other objects, e.g. Vert.x's `JWS.getSignature`, a switch of 13 `Signature.getInstance`).

            The micro project's case gives `AES-256-GCM`. Keycloak: assets 608 to 617, occurrences 3,727 to 3,744, none lost; helpers' digests reach their MACs and KDFs (`HMAC` 22 occurrences to 16, Bouncy Castle's `TLSKDF`, `IESCipher` and `SHA256$HashMac` now `HMAC-SHA-1`, `-SHA-256`, `-MD5`; `HKDF` 7 to 3, `KeyAgreementSpi$XDHwithSHA512HKDF` now `HKDF-SHA-512`), keys reach their ciphers (`secret-key@AES` 31 to 34, Apache Commons Compress' `AES256Options` and NTLM's `DES` keys), and the length constructor adds `RC4-128` (SQL Server's driver) and `HS256` (`AbstractOAuth2IdentityProvider`, a JWS name given as the key's algorithm). Jenkins: assets 137 to 139, occurrences 596 to 602: `CryptoConfidentialKey`'s key is `AES-128`, but its ciphers stay `AES-CBC-PKCS5`, as their `Cipher.getInstance` is in `Secret.getCipher`, and a finding made from a value a caller passes held the value only, not the caller's calls on the object (`init` with the key). Done the same day: where the caller passing the value calls the method of the API's call directly, the finding has the calls its spec lists as next on the path entering from that caller, so that caller's, not the others' (a value passed through several methods keeps the value only, as the hit names the outermost caller). Jenkins: assets 139 to 154, occurrences 602 to 607; `CryptoConfidentialKey`'s ciphers `AES-128` (encrypt, decrypt), `AES-128-CBC-PKCS5` and `AES-128-CFB`; assets split by the function the caller's `init` gives (algorithms with functions 61 of 86 to 71 of 95), e.g. `Protector`'s `AES-CBC-PKCS5` encrypt and decrypt. Keycloak: assets 617 to 615, occurrences 3,744; Bouncy Castle's `CompositeMLKEMEngine` gets its callers' `KeyFactory.generatePublic`, so its EC, X25519 and X448 keys are public keys, not `secret-key`; algorithms with functions 243 of 502 to 248 of 500. Checked on 2026-12-03 (`aCipherHasNoSizeItsKeyMayNotHave`): a generator initialized again between its keys gives their ciphers no size, not a wrong one, as links ignore call order; a getter whose field a setter may replace gave its own key's size, then none, benchmarks unchanged. Then the same day, a choice among the objects a callee returns: a call's result that may be one of several objects inside the method returning it is one finding per object with calls to specified APIs, as an argument that may be several objects is; the objects are those the method creates, its parameters returned (the caller's argument) and parameters another method stored into a field it returns (what the calls to that method pass, e.g. a setter's); where one has calls, it's followed, and where a stored parameter has no call in the analyzed methods, none, as the object may be one they don't show. The getter's cipher is `AES-128-GCM` and `AES-256-GCM`, a helper's choice of a 192- or 128-bit key `AES-192-OFB` and `AES-128-OFB`. Keycloak: occurrences 3,744 to 3,748, assets unchanged, none lost; Bouncy Castle's PBMAC1 (`PKCS12Util`, `PKCS12PBEUtils`, the two key stores) `HMAC` becomes `HMAC-SHA-256` and `HMAC-SHA-512`, the two digests its `getPrf` returns. Jenkins unchanged. A field set by code outside the analyzed classes, e.g. by reflection or deserialization, isn't seen, so a getter's own key's size is stated then. Also not yet: a key's size from a byte array's length (`new SecretKeySpec(new byte[32], "AES")`), and a key pair's keys through `KeyPair.getPublic()`/`getPrivate()` (tried 2026-12-03 with `returnsReceiver` on `generateKeyPair`, `getPublic` and `getPrivate`: the cipher gets the whole generator, no size and a `secret-key` of its algorithm, as the generator's untyped key is typed only at a finding's root; neither benchmark has a pair's key passed to a cipher). Signatures' keys, measured 2026-12-03 and not adopted: `Signature.initSign`/`initVerify` linking their key, as `Cipher.init` does, give no signature a size on either benchmark (Keycloak's are a key factory's, or Ed25519), and the linked key's generation merges into the signature's functions, e.g. mariadb's `ParsecPasswordPlugin` `Ed25519` with `keygen` and `sign`, two Keycloak assets; no asset mixes `keygen` with an operation without them. A wrapper whose engine a helper returns (measured on WildFly, 2026-12-03, after the choice among a callee's objects): `new BufferedAsymmetricBlockCipher(BcImplProvider.createPublicKeyCipher(alg))` in bcpg's `BcPublicKeyDataDecryptorFactory`, `unknown` before, now finds the helper's RSA and ElGamal, but translation reports a wrapper's algorithm where the wrapped engine is created, in the helper, so the occurrences merge with the helper's own and the using site has none: to do, the occurrence at the root's call site where the wrapped object was reached in another method. Keycloak and Jenkins have no such site.
         3. Possible follow-up to part 1 (option 3): where a generator is used without `init` or `initialize`, state its provider's actual default, read from the provider's bytecode (e.g. the JDK's `SecurityProviderConstants`), a fact of the JDK provider resolution selects rather than the enricher's constant.
6. **Stability and caching:** order-independent attachment (1.3), F6 leftovers (1.4), the per-JAR cache by validation (2.4), the facts cache (3.6), and closures across JARs (2.5), to re-scope first: the heap abstraction's expansion at callers covers part of it.
7. **Library and CLI split** (4), **independence from sonar-cryptography** (5), **Quarkus extension** (6).
8. **Distributions and container images** (7), after provider resolution's `--jdk` and `--java-security`, which it builds on.

### 1. Housekeeping before more measurements

These are small and independent. Each one makes the comparisons in later steps more reliable.

1. ~~**Work directory cache keyed by cryptid's build and the SBOM's JARs.**~~ Done 2026-11-26: per-artifact CBOMs are kept under `cbom/<key>/`, a digest of cryptid's version, build time and specs, the `--classpath` mode and every resolved JAR (`CacheKey`).
2. ~~**JDK-only supertypes (F4).**~~ Done 2026-11-26: scanning reads classes outside the JARs from `jrt:/` only (`Types.jdk`). Keycloak's CBOM is unchanged.
3. **Order-independent attachment (redesign 3b-2).** A detection without nodes of its own takes the first child with nodes. Choose by kind instead, and review each difference.
4. **F6 leftovers.** Stop attaching empty child events where no call matches.

### 2. Foundation: result model and analysis API

The [foundation review](foundation.md) found that the results lack a model of their own, the analysis lacks an API, there are two class hierarchies, and phase A interprets the whole program to answer a few questions. The steps below fix that before reachability is built on today's shapes. See its *Order of work*.

1. ~~**Result model and in-memory assembly** (design review F5).~~ Done 2026-11-27; see [foundation.md](foundation.md#phase-1-api-decided-2026-11-26) for the API and the Keycloak figures.
   - `CryptoInventory`, `CryptoAsset`, `AssetOccurrence`, `CodeLocation` and `MethodId`, with properties of our own.
   - Assets merged by content across all artifacts.
   - CycloneDX written from the inventory, with the enclosing method as each occurrence's `symbol`.
   - No per-artifact JSON round trip, and no UUID and prefix heuristics.

   The set of asset contents, locations and lines stays the same on Keycloak.
2. ~~**Analysis API.**~~ Done 2026-11-27: `Cryptid`, `InputArtifact` and `AnalysisOptions`, with `CryptoInventory` as the result; the library owns the cache; `GenerateCbomCommand` is an adapter. See [foundation.md](foundation.md#phase-2-api-decided-2026-11-27).
3. ~~**One program model.**~~ Done 2026-11-27: one class table for spec matching and dispatch, every class visible to every artifact, and `ClasspathScope` and `--classpath` removed. The interned method index moved into step 4. See [foundation.md](foundation.md#phase-3-one-class-table-decided-2026-11-27).
4. **Detection-driven analysis.** See *Detection-driven analysis* in [foundation.md](foundation.md#detection-driven-analysis).
   - ~~Closures: interpret a set of methods with the values interpreting the whole JAR gives.~~ Done 2026-11-27.
   - ~~Answers about callers through the call graph (`DemandCallIndex`), compared with `CallIndex`.~~ Done 2026-11-27.
   - ~~The pipeline switched: phase A only reads, phase B interprets each JAR's candidates' closure, `CallIndex` is in the tests.~~ Done 2026-11-27: Keycloak takes about 12 s instead of 20, with the same CBOM; see [foundation.md](foundation.md#design-2026-11-27).
   - **Per-JAR cache by validation.** Detection records its open questions instead of asking them during the scan, so that a JAR's own result can be kept without the answers, which depend on the whole SBOM. The result is kept with the classes it looked up outside its JAR, and reused while they resolve the same way. Changing one JAR then re-detects that JAR and those that looked up its classes. The questions can use the call graph's method ids, the interned method index left from step 3.

   Output identical per occurrence.
5. **Closures across JARs.** Field values, and constants returned by exact methods, followed into other JARs: today they stop at the JAR boundary, and only arguments passed into parameters cross it. With step 4's closures only the methods involved are interpreted. Output changes, each difference reviewed. See *Closures across JARs* in [foundation.md](foundation.md#design-2026-11-27).

### 2b. Before reachability

1. ~~**API for reachability.**~~ Done 2026-11-27: `AnalysisInput`, `InputArtifact` with `application`, `EntryPoint`, `CryptoInventory.entryPoints`, `AssetOccurrence` with reachability, and `CbomWriter` in the library. See [foundation.md](foundation.md#phase-4-api-for-reachability-decided-2026-11-27).
2. ~~**A call-graph node per copy** of a class in several artifacts, so that a shaded copy isn't reached because the original is.~~ Done 2026-11-27: a type per copy, methods per type, and each artifact's calls resolved to the copies it sees, as spec matching does. Keycloak: 786,908 methods instead of 737,718, and 1,221,942 calls; the same time, and still in a 2 GB heap. `DemandCallIndex` takes the callers of every copy of a method, so its answers and the CBOM are unchanged.
3. ~~**Integer dispatch in the call graph**.~~ Done 2026-11-27: each type's superclass and interfaces as type ids, its methods a sorted range of member ids, and `dispatch` cached per type and member. Its speed is measured with the reachability walk, its first user.

### 3. Reachability and endpoints

This continues [reachability-design.md](reachability-design.md), steps 2 and 3. It is extended by *Endpoints as origins of crypto use* in [foundation.md](foundation.md): crypto use traced from the endpoints external users interact with.

1. ~~**Entry points and instantiated classes.**~~ Done 2026-11-27:
   - Phase A reads annotations (class, method, parameter, with constant values), `META-INF/services` and the manifest's `Main-Class`.
   - `src/main/resources/entry-point-specs.yaml` (`EntryPointSpecs`, which combines sources): JAX-RS, Spring MVC, Quarkus routes, servlets, WebSockets, gRPC, reactive messaging, the Vert.x event bus, scheduled methods, CDI observers, lifecycle methods and `main`. Each spec has a kind and an exposure; addresses are built from constant annotation values; authentication from the method's annotations, else its class's.
   - Instantiated: beans in any artifact, service providers, the classes declaring entry points.
   - `EntryPoint.artifact()` says whose copy of the class it is.
   - CLI: `--application`, by default the artifacts with the SBOM metadata component's `groupId`, and `--entry-points`.

   Keycloak (38 `org.keycloak` artifacts): 638 entry points, 625 of them HTTP, 467 with a path and 158 with a partial address (sub-resources, mounted by locators). Of the 415 operations Keycloak's admin REST API documents (`openapi.json`), 361 match a detected entry point by method and path suffix; the other 54 are collection roots, served by verb-only sub-resource methods, of which there are more than enough, and spot checks match. No authentication is known: Keycloak checks permissions in code, not with annotations. The CBOM is unchanged: entry points come into it with step 3.
2. **Uses and provisions, and exercised entry points**, before the walk (decided 2026-11-27):
   1. ~~cyclonedx-core-java 13, which can write `provides`; the CBOM byte-identical.~~ Done 2026-11-27: 13.5.0, pinned over sonar-cryptography's 12.2.0; Keycloak's CBOM byte-identical.
   2. ~~`AssetOccurrence.role()`: uses and provisions.~~ Done 2026-11-27: a provision when the occurrence's class implements a type of `crypto-implementation-specs.yaml` (the JCA SPIs and providers, Bouncy Castle's primitive interfaces and provider registrations), or when the occurrence calls a specified crypto API of its own artifact, as a library composing its own primitives does; a use otherwise, also where a caller passes a value to a wrapper of its own. Components `dependsOn` the assets of their uses and `provides` those of their provisions. Code that only names an algorithm (xmlsec's `JCEMapper`) counts as a use until a third role is needed.

      Keycloak: 2,449 provisions, 2,447 of them in bcprov and 2 in Elytron's credential module, and 2,055 uses. Component links: 850 `dependsOn` and 501 `provides`, instead of 1,345 `dependsOn`; bcprov provides 499 assets and depends on 22. Assets and occurrences unchanged. Known gap: 50 of bcprov's occurrences stay uses, 21 of them its implementation's own helpers that implement no listed type (`CompositeMLKEMEngine`, `BcKeyStoreSpi`'s inner classes); the others are bcprov calling the JDK's JCA, which are uses.
   3. ~~Roots and callbacks.~~ Done 2026-11-27:
      - Specs gain `callback`, for methods the framework calls on objects that exist, `requiredClassAnnotations`, and `mainClassAnnotations`.
      - Roots: JAX-RS methods and locators in classes with `@Path`, Spring MVC in controllers, WebSocket endpoints in their endpoint classes, servlets, scheduled methods, messaging, `@Startup`, `QuarkusApplication.run`, and `main` only in a manifest's `Main-Class` or a `@QuarkusMain` class.
      - Callbacks: JAX-RS sub-resource methods and locators, CDI observers, `@PostConstruct`. The walk adds them as their classes become instantiated.
      - JAX-RS locators are entry points of their own kind, `http-locator`, with a path and no verb.

      Keycloak: 35 roots (19 HTTP methods, 14 locators, `KeycloakMain.main` and `run`) and 722 callbacks in 145 classes, instead of 638 entry points; the shaded and tool `main`s are gone. The CBOM is unchanged.
3. ~~**Reachability walk and CBOM marking.**~~ Done 2026-11-27:
   - `ReachabilityWalk`: breadth first from the roots, over exact calls, virtual calls dispatched to the instantiated subtypes (also those instantiated later), method handles, static initializers, and the overrides of JDK methods (`Runnable.run`) of instantiated types. The runtime-instantiated classes' constructors are reached with no entry point; an instantiated class's callbacks become entry points.
   - The set of entry points reaching each method, as bitsets propagated over the walk's edges, and a shortest path from the first one: `AssetOccurrence.reachedBy()` and `path()`, set through `CryptoInventory.Builder.reachability`. Without entry points, `unknown`.
   - The CBOM: each occurrence has a `bom-ref`; an asset has `cryptid:reachability` (`reached`, `not-reached`, `unknown`), a `cryptid:reached` per reached occurrence (its `bom-ref`, the number of entry points, the first one), and `evidence.callstack` of its shortest path from an entry point. `metadata` has `cryptid:reachability` and the entry points by kind, exposure and source.
   - Reached and not-reached counts in the log.
   - `--paths` deferred: the call stack gives one path per asset.

   Keycloak: 151,656 of 786,908 methods reached from 745 entry points (35 roots, 710 callbacks), 14,952 types instantiated, in about 1 s; 930 of 4,320 occurrences reached (252 of them only by the runtime) and 209 of 725 assets; the whole run 13 s in a 2 GB heap. Not reached, as expected: `keycloak-admin-cli` (not yet an entry point), most of bcprov's 2,497, client-side `JWTClientSecretCredentialsProvider`. To check: xmlsec has 386 of its 410 occurrences reached, which looks high; the cause may be its static initializers, or a virtual call dispatched to every instantiated subtype.
4. **Services.** Endpoints written as CycloneDX `services` that `dependsOn` the assets they reach, from the sets step 3 computes.
5. **Review the open encoding questions** against real output: property names, services per method or per resource class, whether paths belong in the CBOM, and the `unknown` state.
6. **Facts cache.** The graph facts (edges, instantiations, matched annotations, services) are cached per JAR content too, as detection's results are since step 2.4.
7. **Jenkins' entry points** (parked 2026-12-01). Jenkins reaches 20 of its 92 assets, from 19 servlet filters and 3 `main`s. Measured on 2026-12-01, most of the 72 others are rightly not reached:
   - the CLI's 46, mostly its bundled Bouncy Castle: a client JAR the WAR ships for users to download, which the server doesn't run;
   - library features Jenkins doesn't use: Jetty's digest authentication, Spring Security's HaveIBeenPwned checker and other password encoders, Guava's and commons-codec's hashing, MINA SSHD's MACs (SSH is a plugin).

   The misses are 6 assets, 24 occurrences, in jenkins-core: RSA-2048 of the instance identity (`RSAConfidentialKey.getPrivateKey`) and of usage statistics, AES-128-CBC encrypting secrets (`CryptoConfidentialKey.encrypt`, `Protector.protect`), AES-128-CFB of the agent's JNLP file (`EncryptedSlaveAgentJnlpFile.generateResponse`, an `HttpResponse`), FFDH-3072 in `Connection.diffieHellman`, and AES-128 of usage statistics (`UsageStatistics.getStatData`). They're reached through Stapler: web methods and `HttpResponse`s, Jelly views calling getters, which aren't bytecode, and XStream serializing configuration by reflection. Neither `@Extension` as a bean annotation (121 more classes instantiated) nor the launcher and listener supplied as entry points (`winstone.Launcher#main`, `WebAppMain.contextInitialized`; about 6,900 more methods reached in all) reaches one more asset.

   What's built for it is parked on the `parked-composable-annotations` branch: composed annotations matched where the specs list them as `composable`, with its loose ends in the commit message, among them the Java annotation rules the analyzer doesn't follow (`@Inherited`, `@Repeatable` containers, retention). Next, when a benchmark needs it: Stapler's web methods by Jenkins' own rule (`jenkins.security.stapler.DoActionFilter`; 405 of jenkins-core's 439 public `do*` methods), which needs name patterns, parameter types, and return and thrown types with subtypes; then Jelly views.

What this unlocks in the backlog:
- *Dispatch precision*: the instantiated-class set can narrow `I.m` to the implementations that can actually run.
- *Provided and used algorithms*: `provides` against `dependsOn`, now with reachability as evidence. It needs a role on `AssetOccurrence`, which phase 1 left room for but didn't add.

### 3b. Research: finding crypto assets with less hand-maintained data

cryptid is still exploring (decided 2026-11-28). Research comes before spec completeness: the specs may lag behind library releases while approaches are tried. The aim is the most accurate result for the least spec maintenance, so each approach is tried until its limits are known, and the combination to keep is chosen from the findings. Findings are recorded under each approach as they come in.

**Principle: specs hold only what code can't tell.** Hand-maintained specs are for facts that can't be worked out from the analyzed code, such as which argument carries the algorithm, or `returnsReceiver`. Whatever an analyzed JAR states about itself should come from the JAR. That matches the version in the SBOM and doesn't drift. The JAR is read, never run.

Why it matters: Bouncy Castle 1.86 moved ML-KEM and ML-DSA out of `org.bouncycastle.pqc.crypto.mlkem` and `.mldsa`, to `crypto.params`, `crypto.kems` and `crypto.signers`. The 17 spec entries for the old classes match nothing in 1.86 or 1.87. Counting every class BC moved or removed since 1.81, 64 of the 425 Bouncy Castle entries match nothing in 1.87 (approach 1 below), which includes Keycloak 26.8.2's version. Trying the test dependency at 1.87 (2026-11-28) broke four of sonar-cryptography's ML-KEM and ML-DSA fixtures, as an earlier move broke Kyber and BIKE. The test dependency stays at 1.85, which the fixtures are written for; the research reads the other versions from the local repository.

The idea came from comparing with bc-java's `generateCbom` (`gradle/cbom.gradle`, 2026-11-28). It inventories what bcprov provides by loading the built JAR and reading its providers' service tables and its lightweight API. Each point taken from it is in the [backlog](design-review.md#backlog), with what was deliberately not taken. Most applications using crypto have Bouncy Castle among their dependencies, so its JARs in the SBOM come first.

Independent of steps 3.4 to 3.6.

#### Decision: where specs end and discovery begins (2026-11-28)

Practical quality comes before cataloging. Keycloak's numbers settle it: 2,555 of the 2,584 occurrences detected through Bouncy Castle specs are Bouncy Castle describing its own capabilities. Most of it is never reached, and only 29 are other code calling it. Deriving that catalog from Bouncy Castle's internals would replace the noisiest part of the CBOM with something more fragile. The registration reading depends on Bouncy Castle's coding habits, which already changed once for post-quantum algorithms (recall 99.5% → 87%), and the bridge depends on SPI internals that any refactor can change.

Specs, maintained by hand, hold the contracts and the meanings code can't state:
- the JCA/JCE API: which argument carries the algorithm and in what unit, what links to what, `returnsReceiver`. The JDK adds to it and doesn't break it;
- the crypto APIs applications call outside the JCA, kept small and chosen from real SBOMs. On Keycloak: `JcaContentSignerBuilder`, `AESWrapEngine`, `ConcatenationKDFGenerator`, Argon2, plus bc-fips' API;
- framework contracts: the entry-point specs, and the implementation markers that tell provisions from uses (`crypto-implementation-specs.yaml`);
- meanings that aren't in any code: security levels and quantum vulnerability, CycloneDX primitive classes, and name normalization where no library states it.

Discovered from the analyzed JARs, read and never run:
- values where they're chosen: constants through any number of wrappers, fields, returns, concatenations and class names;
- object composition: which engine a cipher wraps, which digest an HMAC uses;
- name resolution: a provider's registrations, read from the version in the SBOM, as a lookup table (aliases, OIDs, canonical names, the serving class) for the uses that are reached, not as assets of their own (approach 5);
- relevance: entry points, the call graph and reachability;
- drift checks: a warning when spec entries don't match the library version in the SBOM, and the simple-name bridge (approach 4) as a fallback for moved classes.

Not done: a provider's whole catalog reported as assets; naming lightweight classes from SPI internals as primary data (approach 7 stays a measurement); loading or running analyzed code. Case by case on cost: parameter sets read from static fields with constants. Security categories stay a table until Bouncy Castle ships them.

What follows from it:
1. Provisions are reported only where a reached use resolves to them; a provider's own occurrences that nothing reaches leave the default CBOM.
2. The research tests become regression checks run against each new Bouncy Castle release: `BcSpecDriftTest` for the specs, `BcRegistrationsTest` for the reading.
3. Next for the quality of what users see, from the detection backlog: xmlsec's `JCEMapper` registry (about 400 occurrences, 386 of its 410 marked reached), values merged across branches (webauthn4j PSS, DESede sizes), then the Keycloak misses.

#### In progress: xmlsec's `JCEMapper` registry (stopped 2026-11-28, waits on the heap abstraction research below)

What it is: xmlsec's table from XML Signature and Encryption URIs to JCA names. `registerDefaultAlgorithms()` makes `algorithmsMap.put(uri, new Algorithm(keyAlg, jceName, class, ...))` calls with constants, and `translateURItoJCEID(uri)` returns `algorithmsMap.get(uri).jceName`.

Findings:
- **Keycloak doesn't choose these rows.** It signs XML through JSR-105 (`javax.xml.crypto.dsig`, in `XMLSignatureUtil`), whose implementation names its algorithms itself, without `JCEMapper`. It encrypts through `XMLCipher.getInstance(uri)` in `XMLEncryptionUtil`, which the `XMLCipher` specs and the hand `w3c-xml-encryption` table cover.
- **The 276 occurrences at `JCEMapper.java` (68 assets) come from xmlsec's own lookups.** There the key is a run-time value: `this.engineGetURI()` per subclass, or a URI from the incoming document. `Algorithm`'s constructor stores its arguments in fields, and field values are merged over all objects. So every `getInstance` fed by `translateURItoJCEID` resolves through every caller of the constructor, and each registration line becomes a finding "chosen" there. `KeyUtils$KeyType` (72 occurrences) is likely the same pattern; not checked.
- **Tracking maps alone wouldn't remove them.** With an unknown key, "any row of the table" is a correct answer. The question is what to report for an object that comes out of a registry under a key known only at run time.

Options:
- **A, recommended, in two steps.**
  1. Field values per object (the backlog's *fields merged over objects*): a field read on objects with known allocation sites gets only their values, and on an object of unknown origin (a map lookup, an injected parameter) no constants, instead of every constructor caller's. Measure on Keycloak and review each difference.
  2. Maps with constant keys (`put` and `get`), so that lookups with known keys are precise, and the `w3c-xml-encryption` table can be read from xmlsec instead of maintained.
- **B, narrow.** Don't resolve values a constructor stores when the object passes through a collection. Removes the noise, adds no precision, keeps the hand table.

~~To decide: for a field read on an object of unknown origin, report nothing (practical) or everything ever stored there (sound, as today).~~ Decided 2026-11-29: nothing, counted per run; see [heap-abstraction.md](heap-abstraction.md).

#### Direction: a heap abstraction, chosen after research (2026-11-29)

Where cryptid is going, recognized early: discovering facts from the JARs and reporting only what is reached and chosen both come down to one question, which values reach a call and on which objects. Past one method, that means objects named by allocation site, fields per object, and collections by their contracts: the core of a points-to analysis. `Analyzer` is already an abstract interpreter over `AVal`, and `AVal.origins` already names the call sites that create crypto objects. Option A above makes that explicit, and the backlog keeps adding to it: values merged across branches needs control flow and bounded path sensitivity, and overriding dispatch in the object graph is the same kind of work. Option B and hand tables don't scale to the next registry.

The direction is settled. What builds it is not: our own engine, or an existing framework. That is decided by research, before option A is started.

Lines that hold either way:
- **Read, never run.** No `<clinit>`, no concrete execution, no loops unrolled.
- **Library internals not interpreted.** `Map.put` and `get` are modeled by contract, as data, like the JCA specs. `HashMap`'s buckets aren't interpreted.
- **Demand-driven.** Allocation sites are tracked for the objects that reach crypto values, from the detections backward, not for the whole program.
- **Context only where measured.** Allocation sites alone first; one level of caller (factories) only if Keycloak shows it matters.
- **A boundary.** Detection and the model builder ask a few questions: the possible values of argument *i* at a call site, the objects a receiver may be, where they were created. The engine answers them, so that it can be replaced without touching specs, detection or the CBOM.

##### Research: our own engine or a framework

Findings in [heap-abstraction.md](heap-abstraction.md).

- WALA, measured 2026-11-29: set aside as the engine. Its base call graph alone takes 116 to 222 s on Keycloak, and demand queries aren't bounded.
- SootUp, Tai-e, Doop and OPAL, 2026-11-29: not measured. They share what set WALA aside, a whole-program call graph and points-to before any question. The heap abstraction is built in our own engine; next is option A step 1 as a prototype.
- Step 2a on the `heap-abstraction` branch, 2026-11-29: fields per allocation site and objects returned by exact methods. Keycloak: the 276 `JCEMapper` occurrences gone and nothing else changed; time and memory as before. See [heap-abstraction.md](heap-abstraction.md#step-2a-fields-per-allocation-site-measured-2026-11-29).
- Step 2b, 2026-11-29: reads on the receiver, e.g. getters, and the creating calls found in the whole closure. Keycloak: xmlsec's `KeyType` enum, 72 occurrences, gone too; against `main`, 348 occurrences and 75 assets fewer, nothing else changed. See [heap-abstraction.md](heap-abstraction.md#step-2b-reads-on-the-receiver-measured-2026-11-29).
- Step 3, 2026-11-29: maps by contract (`map-contracts.yaml`), keys resolved through exact calls, and tagged fields expanded at callers in other JARs. Keycloak's CBOM is step 2b's; the registry case is precise. See [heap-abstraction.md](heap-abstraction.md#step-3-maps-by-contract-measured-2026-11-29).
- Step 4, 2026-11-29: the `w3c-xml-encryption` table read from xmlsec's `JCEMapper`, wherever an analyzed artifact has the class; the spec keeps where it is, the name format and one correction. Keycloak's CBOM unchanged. See [heap-abstraction.md](heap-abstraction.md#step-4-the-w3c-xml-encryption-table-read-from-xmlsec-2026-11-29).
- Step 5, 2026-11-29: dispatch by the class a receiver's objects are, and one level of context for factories; the setter and factory cases precise, Keycloak's CBOM unchanged. See [heap-abstraction.md](heap-abstraction.md#step-5-dispatch-by-allocated-class-and-factories-2026-11-29).
- Step 6, 2026-11-29: reads on the receiver resolved through the callers' objects, in any JAR; methods returning their receiver followed; callbacks only the JDK calls keep the earlier answer until provider resolution. Keycloak's CBOM unchanged; all of `HeapPrecisionTest` precise. See [heap-abstraction.md](heap-abstraction.md#step-6-reads-on-the-receiver-resolved-through-the-callers-objects-2026-11-29).

Candidates: our own, extending `Analyzer` and `CryptoObjectGraph` (a prototype of option A step 1 on a branch, as the baseline), and SootUp, WALA, OPAL, Tai-e and Doop.

Measured for each:
- **Precision** on the known cases: xmlsec's `JCEMapper` registry, `KeyUtils$KeyType`, the 41 algorithms on one secret key, a factory method called from several places, and webauthn4j PSS and DESede sizes across branches.
- **Scale** on Keycloak 26.8.2: 786,908 methods, a 2 GB heap, about 12 s today, a minute as the reachability target.
- **Demand-driven queries**, or whole-program only.
- **Bytecode only**, read and never loaded, current class file versions, and the JDK read from `jrt:/`.
- **A class per copy**, so that shaded copies stay apart, as the call graph has them since step 2b.2.
- **Library models as data**: collections and other contracts supplied without code in the framework.
- **Reproducible results**, as `ReproducibilityIT` checks.
- **License** (cryptid is Apache-2.0), activity of the project, and the size of the dependency.

Each candidate is time-boxed: if it can't answer the boundary's questions on Keycloak's `JCEMapper` and a few fixtures within it, that is the finding.

What follows from the outcome:
1. The boundary, over today's engine, with output identical per occurrence.
2. Option A step 1, field values per allocation site, in the chosen engine. The unknown-origin question above is answered by then, informed by what the frameworks do.
3. Option A step 2, maps with constant keys, and the `w3c-xml-encryption` table read from xmlsec.
4. Values merged across branches, on the same engine.

#### Approaches to try

Each approach is measured for:
- what it finds and misses against the references below;
- how much hand-maintained data it needs;
- how it holds up across bcprov 1.71 to 1.87;
- what it costs per JAR, and whether its results can be cached by JAR content;
- how it handles shaded copies and bc-fips.

The approaches:

1. **API specs (the baseline).** Today's 515 hand-maintained methods. Measure how many of the Bouncy Castle entries match each bcprov version, to see how fast they drift.

   *Findings, 2026-11-28* (`BcSpecDriftTest`, run with `-Dresearch.bc`; it reads the class files of bcprov, bcpkix and bcutil for each release and matches as `CryptoApiMatcher` does, including a spec's parameter type matching a subtype):
   - 425 of the 534 entries name a Bouncy Castle API. The most that match one release is 419, in 1.80. In 1.85, the test dependency, 384 match. In 1.87, Keycloak 26.8.2's version, 357 match.

     | Release | 1.71 | 1.72 | 1.73–1.77 | 1.78 | 1.79 | 1.80 | 1.81 | 1.82–1.83 | 1.84–1.85 | 1.86 | 1.87 |
     | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
     | Match | 326 | 364 | 380–382 | 401 | 416 | 419 | 418 | 390 | 384 | 362 | 357 |
     | Dropped | 0 | 1 | 0 | 0 | 2 | 2 | 3 | 31 | 37 | 59 | 64 |
   - The entries track no single release. The older entries are missing because the specs name classes added later: 95 in 1.71 and none from 1.80 on. Drift only goes one way: from 1.82 on, more entries stop matching with each release, 64 in 1.87. It comes in jumps. In 1.82 BC removed the legacy NTRU (19 entries), GMSS and qTESLA (10). In 1.84 it moved BIKE, Picnic, Rainbow and SPHINCS+ to `pqc.legacy` and removed `BrokenKDF2BytesGenerator` (6). In 1.86 it moved ML-KEM, ML-DSA, CMCE and Frodo to `crypto.kems`, `.params` and `.signers`, moved Dilithium to `pqc.legacy`, and removed Picnic and Rainbow from it (22). In 1.87 it moved LMS and XMSS to `crypto.signers` (5).
   - Of the 64 entries dropped by 1.87, 30 are moves. For each of them, the owner and every missing parameter type have exactly one class in the release with the same simple name, and the entry matches with those classes (`crypto.kems.MLKEMExtractor(crypto.params.MLKEMPrivateKeyParameters)`). That is approach 4's bridge, and it finds every move. The other 34 entries name classes BC removed without a successor of the same name: legacy NTRU, GMSS, qTESLA, Kyber (superseded by ML-KEM), Picnic, Rainbow, GeMSS and `BrokenKDF2BytesGenerator`.
   - Four entries match no release. They were exported from sonar-cryptography's rules and were never right: `crypto.MessageSigner`, which is `pqc.crypto.MessageSigner` and bridged by simple name; `IsapEngine(IsapEngine$IsapType)`, where BC has `ISAPEngine`; `crypto.engines.NTRUEngine`; and a `GMSSPrivateKeyParameters` constructor with a signature BC never had.
   - Method signatures barely drift: no entry misses only its method from 1.82 on. Before that, the misses are methods added later (`newInstance` on the modes in 1.72, a `JcaContentSignerBuilder` constructor in 1.80). So in Bouncy Castle drift is about where classes live, not about their signatures.

   What this means for the other approaches: a hand-maintained list falls 15% behind within two releases (1.85 to 1.87) when nobody maintains it. A cheap bridge from simple names would recover about half of the loss. The other half is BC removing algorithms. A CBOM should report those too when an application ships an old release, so the specs would have to cover every version, not only the latest one. Facts read from the JAR in the SBOM (approaches 2 and 3) don't have that problem, but they turned out to be fragile in another way: they depend on how Bouncy Castle writes its code (see the decision above).
2. **Self-description in bytecode.** Facts a library states in constants, read with the existing `Analyzer`:
   - provider registrations: `addAlgorithm` and `put` names, aliases and OIDs, given as constant strings and concatenations of static finals. `AES$Mappings` alone makes 202 such calls in 1.86;
   - OID constants: `*ObjectIdentifiers` static fields, built in `<clinit>` by `ASN1ObjectIdentifier` and `branch`, which needs a model of those two;
   - algorithm names: `getAlgorithmName` returning a constant (`AESEngine`: `ldc "AES"`);
   - parameter sets: static fields of parameter-set types with constant constructor arguments, such as `MLKEMParameters("ML-KEM-512", 2)`.

   Limits to find: what isn't constant, and which libraries besides Bouncy Castle state enough of themselves.

   *Findings on provider registrations, 2026-11-28* (`BcRegistrationsTest`, run with `-Dresearch.bc`). The `Analyzer` interprets the whole bcprov JAR. Every `put` on a `java.security.Provider` subclass is then evaluated, and where a key comes from a parameter, through the callers of its method. Callers are bound one at a time, so parameters stay correlated: `addSignatureAlgorithm(provider, "SHA256", "RSA", ...)` gives `SHA256WITHRSA`, not every digest crossed with every scheme. `StringBuilder` chains, `new ASN1ObjectIdentifier(String)` and `branch` are rebuilt from the call sites that created the objects. Nothing else is given by hand: the only facts are the JDK's `Provider.put` and `StringBuilder`, plus Bouncy Castle's OID class, which is stable. The reference is the key set of `BouncyCastleProvider` and `BouncyCastlePQCProvider`, instantiated from the same JAR in the test (on JDK 21), with attribute keys left out.

   | Release | 1.71 | 1.72–1.76 | 1.77 | 1.78–1.80 | 1.81–1.84 | 1.85 | 1.86 | 1.87 |
   | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
   | Reference keys | 2,909 | 3,045–3,377 | 3,422 | 3,584–4,037 | 4,394–4,645 | 5,878 | 6,039 | 6,122 |
   | Recall | 99.5% | 99.5% | 98.9% | 90.8–94.8% | 91.6–93.6% | 88.0% | 87.6% | 87.1% |
   | Precision | 99.5% | 98.0–99.5% | 99.5% | 99.4–99.5% | 99.2–99.8% | 94.5% | 99.4% | 98.9% |

   - **Cost.** 2 to 4 s per bcprov JAR. That covers interpreting the whole JAR, which the pipeline doesn't do today: phase B interprets candidates' closures. The result depends only on the JAR's content, so it can be cached by it.
   - **What it misses.** In 1.87, the 787 missed keys are almost all post-quantum and hybrid registrations built from data rather than constants. Composite KEM and signature names and OIDs come from iterating a `Set` of OIDs and looking each one up in a `Map` (`CompositeIndex`). MQOM's parameter sets come from a `String[][]`, with the OID fetched by reflection (`Class.getField`). The `Analyzer` tracks neither collections nor array elements. So recall falls exactly where Bouncy Castle grows, and where a CBOM matters most, the post-quantum migration. Closing the gap needs arrays and simple collections, constant contents only, added to the `Analyzer`.
   - **What it adds.** The extra keys are registrations that depend on how the JAR is loaded and run, not misreadings:
     - In 1.85, 302 extras, most of them from `Mappings` classes still in the JAR but no longer loaded by the provider (Kyber, for example), and 30 KDF keys. Following which `Mappings` the provider actually loads, from the class-name strings it passes to `loadAlgorithms`, would remove them.
     - In 1.87, 53 KDF keys: the KDF SPIs are in the JAR's Java 25 layer, and the reference ran on JDK 21.
     - Four PKCS12 keystore keys, cause not checked.
   - **Aliases.** 3,088 alias targets are read in 1.87; 24 come out ambiguous. They are ambiguous because the evaluation is path-insensitive. `RSA$Mappings.addPSSSignature` registers `…WITHRSASSA-PSS` only `if (mgf.equals("MGF1"))`, but the evaluation reads it for SHAKE128 and SHAKE256 too. This is the backlog's *values merged across branches*, with the branch condition on a parameter.
   - **Against cryptid's `bc-signature-aliases` table.** 8 of its 13 entries name the same registered service on both sides, in every release from 1.71 to 1.87. The other 5 are the PSS entries just described. Bouncy Castle states the same equivalence (`Alg.Alias.Signature.SHA256WITHRSASSA-PSS` → `SHA256WITHRSAANDMGF1`), and the evaluation finds it ambiguous only because of the `MGF1` branch. So the table is derivable from the JAR once that branch is resolved. *Resolved on 2026-11-30 (step 4.3): all 13 agree, no alias is ambiguous, and the table is gone.*

   - **Class names.** Bouncy Castle names most SPI classes as `PREFIX + "$ECB"`, with `PREFIX = Blowfish.class.getName()`, which javac doesn't fold. The `Analyzer` now folds `X.class.getName()` and `getSimpleName()` into constants (2026-11-28). That doubles the services whose class is read in 1.87, from 1,330 to 2,332, and leaves Keycloak's CBOM unchanged.

   Not yet tried: OID constants on their own, `getAlgorithmName`, and parameter sets.
3. **Detection on stable types.** Specs only on types that rarely change, such as the JCA engine classes and Bouncy Castle's core interfaces (`Digest`, `BlockCipher`, `Signer`, `EncapsulatedSecretGenerator`, ...). Which concrete class is involved, and what it is, comes from approach 2. A generic construction is recognized from its constructor's parameter types (`HMac(Digest)`). Limits to find: how often object flow knows the concrete class at the call, and constructions with no common interface (J-PAKE, SRP-6a, OWL, HPKE, BLS12-381).
4. **Moved-class matching.** A spec's class found in another version by its simple name, interfaces and constructor shapes. A cheap bridge for approach 1 while the others mature; it would have covered the 1.86 move.
5. **Provider resolution.** `getInstance(name[, provider])` linked to the registration that serves it, in Bouncy Castle's providers and in the JDK's (`jrt:/`). This checks names without an aliases table, links a use to the provision that serves it, and gives `provides` without detected occurrences. Today 21 bcprov helpers implement no listed type (`CompositeMLKEMEngine`); measure against them.
6. **Vocabulary scan.** Algorithm names, OIDs and URIs found as constants anywhere in the bytecode, matched against a vocabulary harvested by approach 2 rather than written by hand. Low precision by design, so it isn't for the CBOM. It sets a recall ceiling: what it finds and the others don't is a candidate miss to review.

7. **The JCA as the floor** (added 2026-11-28). The JCA is the API most code using crypto builds on, and it doesn't drift: the JDK adds to it (`KEM` in 21, `KDF` in 25) and doesn't move or remove it. Specs stay on the JCA, where values passed down through wrappers are already followed to the call. A provider's own description comes from its registrations, read through the JDK's `Provider.put` (approach 2). Its lightweight classes are named by the services whose SPI classes build them: `Cipher.BLOWFISH` → `Blowfish$ECB` → `new BlowfishEngine()`. Code that never reaches the JCA, Bouncy Castle's lightweight API used directly and other pure-Java implementations, still needs approach 2's constants or specs.

   *Findings, 2026-11-28:*
   - **Where Keycloak's findings come from.** These counts are by the API at each occurrence (`additionalContext`). 1,040 of the 4,320 occurrences are JCA calls, 696 are values passed to wrappers, which are JCA underneath except for a few, and 2,584 come from Bouncy Castle API specs. Of those 2,584, 2,555 are inside Bouncy Castle's own JARs: the library describing itself, which its registrations state without specs. Only 29 are other code calling Bouncy Castle: 23 `JcaContentSignerBuilder`, which takes a JCA name; 4 `AESWrapEngine` (Keycloak's crypto providers); 1 `ConcatenationKDFGenerator`; and 1 `Argon2BytesGenerator`.
   - **The bridge** (`BcSpiBridgeTest`). It follows each registered class's methods and those of its superclasses in the JAR, and their nested and anonymous classes, through static calls, constructors and constructor references, not virtual calls. In 1.87 it builds 196 of the 263 classes the specs construct; in 1.71, 190 of 247. What it doesn't build has no JCA service in Bouncy Castle (the lightweight-cryptography candidates Elephant, ISAP, PhotonBeetle, Sparkle and Xoodyak; `AESFastEngine` and `AESLightEngine`; `NullEngine`; parameter classes; legacy SABER), or is built through a virtual call (`RSAEngine`, the KDF generators, `MGF1BytesGenerator`). It also builds 242 lightweight classes in 1.87 that no spec constructs. Among them are 1.87's renamed Ascon classes (`AsconHash256`, `AsconXof128`, `AsconCXof128`), which the specs miss, though helpers and base classes inflate that count.
   - **Naming** (measured on 2026-11-28 with a test not kept in the repository, since the approach was set aside). A shared primitive is built by many services (`SHA1Digest` by 144, `KeccakDigest` by 143), so naming a class needs the service built with it directly. That service is found by following the SPI's no-argument constructor, the one the JCA calls, to the objects it hands its superclass, through `this(...)`. Anonymous providers are looked through to what they return (`new BlockCipherProvider() { get() { return AESEngine.newInstance(); } }`), and static factories to what they build from their arguments (`DigestFactory.createSHA256()`, `CBCBlockCipher.newInstance(engine)`). Each service gets a tree of objects, such as `CBCBlockCipher(AESEngine) + SHA256Digest + SHA256Digest` for a PBE cipher. A service names a class when its whole tree is that one object.

     | Release | Spec classes | Named | One name | One type, several names | Several types | Only inside others | In no tree |
     | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
     | 1.71 | 247 | 92 | 77 | 14 | 1 | 46 | 109 |
     | 1.85 | 283 | 94 | 69 | 13 | 12 | 44 | 145 |
     | 1.87 | 263 | 89 | 66 | 11 | 12 | 46 | 128 |

     - **One name.** All 66 agree with the kind of object the spec gives them: `MessageDigest` for `DigestContext`, `Cipher` for `CipherContext`, and so on. Examples: `AESEngine` → `Cipher.AES`, `Poly1305` → `Mac.POLY1305`, `SM2Signer` → `Signature.SM3WITHSM2`, `Blake3Digest` → `MessageDigest.BLAKE3-256`.
     - **One type, several names.** These are families of parameter sets in one class, the constructor's constants telling them apart: `Blake2b-160` to `-512`, `Falcon-512` and `-1024`, `Threefish-256` to `-1024`.
     - **Several types.** These come from SPIs built with one part of the algorithm that complete the rest at init. The SM2 ciphers are built with their digest only, so `SHA1Digest` is also `Cipher.SM2WITHSHA1`; the HKDF factories likewise get only the digest, and RSA-PSS only `RSABlindedEngine`.
     - **Only inside others.** These are generic constructions and parts, named by the structure they appear in rather than by a service: `HMac(SkeinDigest)`, `GMac(GCMBlockCipher)`, `ECDSASigner(HMacDSAKCalculator(SHA3Digest))`, `ECDHRawAgreement + KDF2BytesGenerator(SHA256Digest)`. That is the composition the specs encode with `link` arguments.
     - **In no tree.** The rest have no JCA service, or are built through virtual calls (the bridge's first finding).
     - **Post-quantum signers.** Their SPIs are built with a signer and a parameter object (`SnovaSigner + SnovaParameters`, 88 services; UOV, SDitH, FAEST and AIMer likewise). The name lies in which parameter set, a static field built from constants, which is approach 2's *parameter sets*.

   Outcome: approach 7 stays a measurement (see *Decision: where specs end and discovery begins*). The registrations are used as a name lookup for reached uses (approach 5); the trees and the naming don't replace specs, since they depend on Bouncy Castle's SPI internals.

#### References to measure against

- sonar-cryptography's fixtures, knowing they lag behind Bouncy Castle;
- bc-java's `generateCbom` output, as ground truth for what a bcprov version provides;
- the Keycloak 26.8.2 CBOM, with each difference reviewed;
- the bcprov version matrix, 1.71 to 1.87 in the local repository.

#### Smaller items from the same comparison

Not research; they fit around it.

- **Security levels.** `nistQuantumSecurityLevel` and `classicalSecurityLevel`, keyed by the asset's content:
  - post-quantum parameter sets by their category;
  - hybrids by their ML-KEM or ML-DSA component;
  - quantum-vulnerable schemes as 0;
  - classical strength where the curve or a constant key size fixes it;
  - nothing for unknowns.

  The CBOM refuses values outside the 1.6 schema's ranges. Released bcprov (1.87) has no security categories, since `PQCParameters` exists only in the bc-java checkout. Until then this is a table: a case of what code can't tell yet.
- **Reproducible metadata.** `SOURCE_DATE_EPOCH` for the timestamp and a name-based `serialNumber`, so that `ReproducibilityIT` can compare whole files.

### 4. Library and CLI split

This is reachability step 4. With the API of step 2.2 in place, it moves packages into modules without changing the API. It also moves writing the CBOM into the library, in a shape the Quarkus extension can use, and takes `public` off what isn't API.

- A library module whose input is `InputArtifact`s and optional entry points.
- The CLI on top of it: SBOM reading, Maven resolution and the CycloneDX file.

### 5. Independence from sonar-cryptography

This is reachability step 5. It can be done at any point before publishing.

1. Events hold values of our own: the spec argument, the constant and the `CodeLocation`. Translation into sonar-cryptography's types then happens in `model` only (foundation G2).
2. Replace `java` and `engine` with our own code: records for the roughly 70 value and context classes, and our own dispatch in place of the 11 context translators. This removes the reflection in `CryptoAssetModeler`, the `Tree` stand-in and the exclusions in `pom.xml`.
3. Copy the sources of `mapper`, `enricher` and `output` into a module, with a NOTICE and a POM of its own. First check that they build on their own.
4. Ask upstream to publish those three modules to Central. This is worth doing whatever the outcome of 3.

This also closes these backlog items: *Distribution* (the `Tree` marker) and *Upstream changes to sonar-cryptography*.

When the model and output are ours, fix where they come from the corrections made on top of them since CycloneDX 1.7 (2026-12-01), and report them upstream meanwhile:
- the output builder predates 1.7: its model's key wraps come out `other`, which `AssetCollector` makes `key-wrap`;
- an `other` or `unknown` primitive is filled from CycloneDX's registry where the variants matching the name agree (`AssetCollector`), e.g. `PBKDF2`, `SCRYPT`, the MTC `ECDSA-P256-SHA256`;
- the translators don't pass the kind their API implies: DH from `KeyAgreement.getInstance("DH")` comes out public-key encryption, which `CryptoAssetModeler.ofApi` corrects by setting the node's kind through reflection (two of sonar-cryptography's fixtures, `JcaKeyAgreementGetInstanceTestFile` and `JcaKeyAgreementGenerateSecretAlgorithmTestFile`, expect the uncorrected `(PublicKeyEncryption) FFDH-3072`, and differ in the fixture baseline since); and DH names itself with its key length only as public-key encryption, so a key agreement's is `FFDH`, its size in `parameterSetIdentifier`;
- the translators make an untyped key of a `KeyContext`, which the output writes as a secret key: a spec's `keys` makes a key pair generator's key a public and a private key (`AssetAssembler.withKeys`; five of sonar-cryptography's fixtures, the `KeyPairGenerator.getInstance` lines of `JcaKeyPairGeneratorGetInstanceTestFile`, `JcaKeyPairGeneratorInitializeTestFile`, `JcaECPrivateKeySpecTestFile`, `BcECDHBasicAgreementTestFile` and `BcSM2EngineTestFile`, expect the untyped `(Key) RSA` or `(Key) EC`, and differ from the baseline since 2026-12-02);
- the enricher states default key lengths as found, and the model's fixed block sizes become the output's `parameterSetIdentifier`: `CryptoAssetModeler.withoutAssumedSizes` takes both out (5.3.3; ten of sonar-cryptography's fixtures expect the defaults, e.g. `AES-128-ECB-PKCS5`, `DSA-2048-SHA-384`, and differ from the baseline since 2026-12-02);
- errors in the model classes, not corrected: `Poly1305` is a digest (a MAC), `LMS` from Bouncy Castle's `LMSContext` a digest (a signature), and Bouncy Castle's agreement classes (`DHBasicAgreement` and the like) are specified with a `KeyContext`, so their DH stays public-key encryption.

**Output taken over** (2026-12-05): `FindingParts` makes a finding's nodes the parts `CBOMOutputFile` made CycloneDX components of, with the same names, properties, occurrences and links, and `AssetCollector` converts them into the result model directly, without CycloneDX's model in between, random bom-refs or the UUIDs it put in material's names. Shown equal before the old path was removed: on sonar-cryptography's fixtures and Bouncy Castle's provider JAR, 2,448 findings, the same 375 assets, properties, occurrences and links (one fixture finding the old path rejected, a protocol's `cryptoRefArray`); Keycloak's, Jenkins' and WildFly's CBOMs equal in canonical form, but for one WildFly asset that differs between runs of the same build (Apache CXF's `CryptoUtils:584`, one or two AES variants; to look into). The output module is still a transitive dependency, through `com.ibm:java`.

The order these suggest (2026-12-02): every correction above puts back what a sonar-cryptography stage didn't have and cryptid did (the API's context, value flow, which generator was initialized), after the stage, through reflection or a shared map that's safe only as a later step is idempotent. So take over the output first, which `AssetCollector` already turns back into properties of ours, writing from the nodes removes a layer, and the 1.7 gaps are there; then the enricher, about 19 classes, keeping OIDs and functions; then `mapper`'s model classes and the translators, the largest part and still useful, after measuring how much of them CycloneDX's registry covers (an open decision).

Measure: the fixture baseline and the Keycloak CBOM are unchanged, and the build needs nothing outside Maven Central.

### 6. Quarkus extension

This needs a separate design once steps 2 to 5 hold up. It supplies `InputArtifact`s from the application model, and entry points with full HTTP paths from the build.

### 7. Distributions and container images

Proposed 2026-11-30, not started. Analyze the files a distribution or a container image actually holds, verified against the SBOM, instead of resolving each component's JAR from Maven repositories; in an image, also use its JDK, its `java.security` and, opt-in, its trust stores. Each step needs its API reviewed first.

1. **`--distribution <zip|dir>`.** The SBOM locates the files: in Keycloak 26.8.2's, 534 libraries record their path in the distribution (`evidence.occurrences[].location`, e.g. `lib/lib/main/com.apicatalog.titanium-json-ld-1.3.3.jar`) and 557 components a SHA-256. A component whose file is missing or whose hash differs fails the run. JARs the SBOM doesn't list are analyzed and reported as the distribution's own, not dropped: `providers/` (a deployer's extensions) and `lib/quarkus/` (the bytecode `kc.sh build` generates and transforms in an optimized image). An SBOM without locations falls back to an index of the distribution's JARs by SHA-256; nested JARs (Spring Boot's `BOOT-INF/lib`) need more.

   *Measured 2026-12-03 against the release ZIP (`keycloak-26.8.2`, extracted):* our test SBOM isn't the release's. It was generated by building [keycloak/keycloak#51743](https://github.com/keycloak/keycloak/pull/51743) (open: distribution SBOM generation, with `quarkus-cyclonedx` and an assembly SBOM handler), with Keycloak's versions changed to 26.8.2. So it lists 57 components the release doesn't ship, what the PR adds to the build (`quarkus-cyclonedx`'s dependencies in `lib/lib/deployment`: `cyclonedx-core-java`, Maven resolver, `plexus-cipher`, `packageurl-java`, ...; brotli4j in `lib/lib/main`), which cryptid resolves and analyzes, 16 occurrences in Keycloak's CBOM (`cyclonedx-core-java` 8, `plexus-cipher` 5, Maven resolver 3); and 44 of its SHA-256 are the PR build's, not the release's (Keycloak's own JARs, `generated-bytecode.jar`). Every file of the ZIP is listed. The JARs resolved from Maven are byte for byte the ZIP's, 478 of 480: the other two are `lib/app/keycloak.jar`, a 2.5 KB launcher Quarkus generates, not the `keycloak-quarkus-server-app` artifact, and H2 (cause not checked). Whether a release's own SBOM would match its files is untested until Keycloak publishes one. The test SBOM is now derived from the ZIP (`src/test/scripts/ReleaseSbom.java`, 2026-12-03): the 57 components and the two nested in one of them removed, the hashes the ZIP's; Keycloak's CBOM from 3,737 occurrences to 3,721 and 615 assets to 613, the 16 occurrences of the PR's tools (Maven resolver's `AuthenticationDigest`, `plexus-cipher`'s `PBECipher`, `cyclonedx-core-java`'s `Hash`) gone, nothing else changed, 606 occurrences reached as before. `lib/quarkus` holds `generated-bytecode.jar` (1,378 classes) and `transformed-bytecode.jar` (175, mostly Hibernate-enhanced JPA entities), listed as `pkg:generic` files; neither references a crypto API, so they matter for reachability (beans and endpoints wired at build time, classes that replace libraries'), not for findings.
2. **A local image:** `--image-archive <tar>` (`podman save`, OCI layout) or an extracted root filesystem. Layers applied in order, whiteouts honoured, only the paths needed extracted. The distribution's root is located through the SBOM (`/opt/keycloak` for Keycloak), or given with `--distribution-root`; the SBOM's metadata component not found there fails the run.
3. **The image's JDK:** `JAVA_HOME` from the image config, else `java` on its `PATH`, symlinks (`/etc/alternatives`) resolved inside the image, then read as `--jdk <path>` is. The effective `java.security` includes the system crypto policy on UBI (`/etc/crypto-policies/back-ends/java.config`), and the image config's `ENV` may carry `-Djava.security.properties=` (`JAVA_OPTS`, `JAVA_OPTS_APPEND`). FIPS mode is decided by the host's kernel at runtime, not by the image: the CBOM records what was assumed, or it's an option. To check: loading the image JDK's `jrt-fs.jar` when cryptid runs on an older JDK.
4. **Trust stores**, opt-in, as [certificates.md](certificates.md) sketches: `--trust-store <path>`, resolved inside the image (the JDK's `cacerts`, `/etc/pki/java/cacerts`) or on the host for a deployment's mounted truststore, each certificate's origin marked. Keycloak's image holds UBI9's 146 CA anchors and none of its own; certificates mounted or generated at deployment stay out of reach, and the CBOM says so.
5. **Parents that aren't JARs** (recorded 2026-12-03). Nested components are analyzed in their parent's JAR, not resolved; a parent cryptid doesn't analyze takes its nested components with it (see the [coverage gaps](coverage-gaps.md#fixed), "Nested components"). Jenkins' WAR, its SBOM's metadata component, embeds winstone at `executable/winstone.jar`, as the SBOM records, with Jetty merged into it: 16 Jetty occurrences (its digest authenticators, credential MD5 and WebSocket SHA-1) aren't reported since. A WAR resolves from Maven: analyze what it holds that no top-level component covers, its own classes (`WEB-INF/classes`, the executable WAR's launcher) and the JARs embedded at the locations the SBOM records, a nested component's findings its own where it's a JAR file of its own and the parent's where its classes are merged. Parents that aren't Maven artifacts, such as WildFly's `pkg:generic` client JARs, need the distribution's files, step 1.
6. **`--image <ref>`:** pulled from a registry without a daemon, through jib-core's registry client (Apache-2.0; `~/.docker/config.json` and credential helpers) or `skopeo`; `--platform` for multi-architecture images.
7. **Configuration as data** (proposed 2026-12-03). A distribution's configuration chooses much of its cryptography: Keycloak's `conf/keycloak.conf` (`https-protocols`, `https-cipher-suites`, `fips-mode`, key stores), Quarkus' and WildFly's configuration. Split as for code, specs for contracts and bytecode for facts: what an option means is a contract, kept as data per product, e.g. `https-protocols` gives TLS versions, `fips-mode=strict` approved algorithms only; an option's default is a fact, read from the bytecode declaring it (Keycloak's option definitions, Quarkus' config mappings), as constants are today; the value set comes from the distribution's files, or the image's environment. Each asset found this way says it's configured, and whether by a default or a value set. Out of reach: realm settings in Keycloak's database, secrets mounted at deployment. Keycloak 26.8.2's ZIP sets nothing (`keycloak.conf` is comments only) and its `conf/truststores` is empty, so its configured assets are the options' defaults.

Measure: Keycloak's CBOM from `--distribution` with its ZIP equals today's from the SBOM alone, plus the JARs the SBOM doesn't list; from the image, the differences are the image's JDK and what `kc.sh build` generated, each reviewed.

## Detection backlog

Pull from this list between steps, or when a coverage comparison points at an item. It is ordered by value: Keycloak misses first, then precision, then breadth.

| Item | Why now | Source |
| --- | --- | --- |
| Values derived from parameters (concatenation recipes) | No Keycloak miss: the 3 listed were checked on 2026-11-29 and aren't uses (see [coverage gaps](coverage-gaps.md)). Arrays and collections moved into provider resolution, where registration reading needs them | backlog, coverage gaps |
| Overriding dispatch in the object graph | 1 Keycloak miss: `DefaultRsaKeyEncryption256JWEAlgorithmProvider`. Reuses the `Hierarchy` from the call graph. For values, calls dispatch by the class a receiver's objects are since 2026-11-29 (heap abstraction, step 5); objects in `CryptoObjectGraph` don't yet | coverage gaps, *Object flow limits* |
| ~~Fields merged over objects (field values per allocation site)~~ | Done on the `heap-abstraction` branch, 2026-11-29: see [heap-abstraction.md](heap-abstraction.md) | backlog |
| Alternative calls merged, and values merged across branches | Wrong results (webauthn4j PSS, DESede sizes). Needs control flow, then bounded path sensitivity | backlog |
| Variants an API rejects, for more APIs | Only `Signature`, `Mac`, `MessageDigest` and secret keys are checked | backlog |
| Bouncy Castle FIPS API | `keycloak-crypto-fips1402` is unreported by any tool. Needs owner-qualified static fields and a names table | backlog |
| Argon2 parameters, scrypt, bcrypt | Spec work with `returnsReceiver` | backlog |
| Fixture gaps (about 8) | Tracked by `FixtureConformanceTest` | backlog |
| IVs as assets | 4 Keycloak occurrences; low priority | coverage gaps |
| Shaded code attribution | Open question: the shading component or the original library | backlog |
| Shipped command-line tools | Keycloak's distribution ships `kcadm` and `kcreg` (`KcAdmMain`, `KcRegMain`), which its users run. They're applications of their own, left out of the default entry points since 2026-11-27; a user can supply them with `--entry-points`. Tracking them means telling a distribution's tools apart from shaded and build-time `main`s, e.g. from its launch scripts (`bin/kcadm.sh`) or the SBOM's file components, and reporting their reachability apart from the server's | step 2 review |
| Dependencies per occurrence | `dependsOn` is the union over an asset's occurrences, e.g. one generic `secret-key` depending on 192 algorithms. Recording it per occurrence makes it precise, and suits reachability | [foundation.md](foundation.md#phase-1-api-decided-2026-11-26) |

## Performance and operations

- **Memory and archives.** Keycloak completes in a 2 GB heap but not in 1.5 GB, before and after detection-driven analysis: what bounds it isn't measured yet. Candidates are the call graph, the class table, the JARs parsed by 16 threads at once, and `JarCache` keeping every JAR open; a bound on open JARs (smallrye-common-archive) may help.
- **Object flow by summaries, if paths get costly.** Without a depth limit, `CryptoObjectGraph` enumerates simple paths of call sites, which is exponential in the worst case, though Keycloak shows no cost. If a measurement shows one, the fix is per-method summaries rather than a limit: the calls made on each parameter, and what each method returns, computed to a fixpoint and applied at each call site, with parameters resolved there as `Callers` does. The same summaries would serve values and objects.
- **Analysis on demand (redesign step 5)** moved into the foundation work as step 2.4, *Detection-driven analysis*.
- **Positions.** Column offsets, and lines for classes without line tables. The enclosing method is in the result model since step 2.1, and in the CBOM as `symbol`; the bytecode offset isn't.

## Open decisions

Collected from the design docs, so that none of them gets lost:

- **Reachability calls to confirm**:
  - instantiated-only dispatch;
  - overrides of JDK methods are reached;
  - method handles are reached when they are created;
  - entry points are searched for in top-level artifacts only.
- **CBOM encoding** of reachability: property names, and where paths go.
- **Endpoints** ([foundation.md](foundation.md#open-questions)):
  - one service per handler method or per resource class;
  - the exposure of messaging;
  - which authentication annotations to read;
  - whether endpoint sets fit the time target.
- **The rule-based reference tests** after the sonar-cryptography step: keep them as test-only, or retire them with a frozen baseline.
- **Name of the Quarkus extension**: `quarkus-cbom` or `quarkus-cryptid`.
- **Shared data**: check how much of `mapper` the CycloneDX registry covers. This decides how far the alignment can go.
- ~~**The engine for the heap abstraction**, and what a field read on an object of unknown origin reports.~~ Decided 2026-11-29: our own engine; nothing, counted per run; budgets in steps. See *Plan for our own engine* in [heap-abstraction.md](heap-abstraction.md). See *Direction: a heap abstraction* in step 3b.
- ~~**Which approaches to combine** for finding crypto assets.~~ Decided 2026-11-28: see *Decision: where specs end and discovery begins* in step 3b.
- **Certificate-handling APIs** as PKIX evidence, without calling them certificates: set aside, and not ruled out.
