# Design review

A record of its time: what's still open of it is in the [roadmap](roadmap.md).

Findings from reviewing the implementation against its [architecture](architecture.md), and a plan for a more direct design for Java. Reviewed 2026-11-08; the status column is kept up to date.

| | Finding | Kind | Status |
| --- | --- | --- | --- |
| F1 | Results vary between runs | defect | fixed |
| F2 | Wrong sonar-cryptography version in the CBOM metadata | defect | fixed |
| F3 | Every method is interpreted twice | design | fixed |
| F4 | The tool's own classpath leaks into the analysis | design | fixed |
| F5 | Results round-trip through JSON and string heuristics | design | fixed |
| F6 | Dead and unused weight | cleanup | partly done |
| F7 | Object flow stops at method boundaries | limit | done |

## F1. Results vary between runs (fixed)

Six single-threaded runs on one JAR reported `DSA-2048`, `DSA-256` and `DSA--1` at wildfly-elytron-x500-cert `SelfSignedX509CertificateAndSigningKey.java:367`, a `KeyPairGenerator.initialize(keySize)` whose field holds −1, 256 or 2048 depending on the algorithm. Three causes:

- `AVal` held constants and origins in `Set.of`/`Set.copyOf`, whose iteration order the JDK randomizes per JVM, and `Detector` fed values to the factories in that order.
- All possible values of one argument went into one store, which translates into one asset with an arbitrary one of them.
- `CbomAssembler` de-duplicated on the asset name without its UUID, location and line, so keys of different sizes counted as duplicates; which one was kept depended on the random order of sonar-cryptography's output, and the dropped ones left dangling dependency entries.

Fix: sorted constants and origins in `AVal`, sorted call sites in `CallIndex`, one finding per value of a multi-valued detectable argument (up to 16 combinations; an over-approximation, since the analysis isn't path-sensitive), and de-duplication on asset content with assets sorted first and links of dropped duplicates redirected. `ReproducibilityIT` runs the CLI three times on that JAR and compares the CBOMs; two Keycloak runs are identical per occurrence.

## F2. Wrong sonar-cryptography version in the CBOM metadata (fixed)

`CbomAssembler` reads `Package.getImplementationVersion()`. In the uber-jar the merged manifest is the application's, so the CBOM reports sonar-cryptography `1.0.0-SNAPSHOT` instead of 1.7.0. Fix: `BuildInfo`, generated from `src/main/java-templates` by templating-maven-plugin, holds the tool's version and `${sonar-cryptography.version}` from the pom, and the metadata uses both. `SampleSbomIT` checks the tool versions in the CBOM written by the runner JAR.

## F3. Every method is interpreted twice (fixed)

Phase A and phase B each create an `Analyzer` and interpret the whole JAR. Phase B only needs methods calling one of the 515 matcher keys, and only 8.3% of Keycloak's 88,337 classes reference `javax/crypto`, `java/security`, `org/bouncycastle/{crypto,pqc}` or `javax/net/ssl` at all (an upper bound, since `java/security` also covers non-crypto classes). A constant-pool pre-filter, or keeping phase A's results, would skip most of phase B.

Fix: phase A keeps, for each JAR to be scanned, the methods with a call site that passes `Detector`'s pre-check (a root rule by method name whose owner types include the call's owner or, for non-exact rules, one of its supertypes), with their call sites from the final round of the field fixpoint. Phase B runs detection on those only and doesn't analyze the JAR again. `Detector` finds nothing in the other methods, so the CBOM is unchanged; the screen uses the same `Types` lookup as detection, so subclasses of crypto types are kept. Keycloak 26.8.2, same CBOM per occurrence:

| | before | after |
| --- | ---: | ---: |
| total | 34 s | 24 s |
| phase A (index) | 15 s | 21 s |
| methods scanned in phase B | all | 1,958 |
| peak RSS | 8.6 GB | 7.2 GB |

Phase A now carries the pre-check; the remaining cost is its interpretation of every method, up to 10 rounds per JAR until field values settle.

## F4. The tool's own classpath leaks into the analysis (fixed)

`Types` falls back to `ClassLoader.getSystemClassLoader()` for supertypes, that is the runner JAR. A scanned class's hierarchy can then depend on which of the tool's dependencies are present, a set tree-shaking changes. The fallback should be the JDK only (`jrt:/`).

Fix (2026-11-26): scanning uses `Types.jdk`, which falls back to the runtime image through the `jrt:/` file system and nothing else; `TypesTest` checks that a Bouncy Castle class on the test classpath isn't resolved. Tests that match against Bouncy Castle from their own classpath still pass a class loader. Keycloak: the same CBOM per occurrence.

## F5. Results round-trip through JSON and string heuristics (fixed)

Per-artifact nodes become a CycloneDX `Bom`, are edited, written as JSON and parsed back for assembly. Identity is then rebuilt from strings: UUIDs stripped from names to de-duplicate, owners guessed from the `g/a/v` prefix of locations. An in-memory model with the artifact and call site attached would need neither; JSON can stay as the cache format.

Fix (2026-11-27): the result model of [foundation.md](foundation.md#phase-1-api-decided-2026-11-26). Assets carry their `CodeLocation`s with the artifact and enclosing method, are merged by `equals` on name and properties, and the CBOM is written from the merged `CryptoInventory`. The UUIDs of sonar-cryptography's output are handled in `AssetCollector` alone, and the work directory keeps the model as JSON (`InventoryJson`).

## F6. Dead and unused weight

- `CryptoCallGraph` (988 lines, the sources-era planner for joint scans of sources JARs) was unreferenced: removed.
- `com.ibm:rules` ships nothing (0 classes kept); it can move to test scope, where `FixtureConformanceTest` uses `InventoryRule`.
- `Detector.follow` attaches an empty child store for every next or depending rule even when no call matches; translation ignores them.
- engine `callstack` and `hooks` (23 classes) ship only because `DetectionStore` implements the hook observer.

## F7. Object flow stops at method boundaries

Constant values resolve across methods (`CallIndex`), but next and depending rules follow objects within one method only. A `Cipher` created in a factory method and initialized by its caller loses its `init` details.

Done: `CryptoObjectGraph` is built over all candidate methods of a JAR and follows objects through arguments into callees and through return values back to callers, up to 4 calls away, along a call path. A parameter resolves to the argument of the caller on the path; at the start of a path it doesn't climb to all callers, since each caller is a finding of its own. See [the step 6 findings](detection-redesign.md#step-6-findings-objects-across-methods).

## A more direct design for Java

[Detection redesign](detection-redesign.md) proposes going further than the steps below: API specifications as data and an object graph of crypto objects, instead of rule trees, which also removes the SonarSource libraries.

The analysis core (`Analyzer`, `AVal`, `CallIndex`) is independent of sonar. The complexity sits in the middle, where bytecode facts are reshaped into sonar-era abstractions (`Tree`, `IScanContext`, `DetectionStore` with hooks), and at the end, where identity is rebuilt from strings. The plan keeps sonar-cryptography's knowledge (rules as data, the node model, mappers, reorganizer, enricher, CycloneDX builders) and replaces the plumbing between them with a small model of our own.

| Keep | Replace or drop |
| --- | --- |
| `Analyzer`, `AVal`, `CallIndex`, `JarCache` | `DetectionStore` and `StoreAccess`, by our own `Detection` tree |
| sonar-cryptography's Java rules, read once at startup | the `ITranslator` subclass, by a direct walk calling the context translators |
| `IContextTranslation` translators, mappers, `Reorganizer`, `Enricher` | the `Tree` marker, `ScanContext` and `InputFile`, once stores are gone |
| CycloneDX builders, or a small builder over `INode` | the per-artifact JSON round trip, by in-memory results (JSON only as a cache) |
| Quarkus CLI, Maven resolution | `com.ibm:rules` at runtime |

Target model:

```text
RuleTable                       // built once from JavaDetectionRules.rules(), immutable
  Map<MethodKey(owner, name, descriptor pattern), List<RuleNode>>
  RuleNode(id, exactTypes, context, bundle, action, params[], next[])
  Param(index, ValueFactory?, movedUnder?, dependents[])
  ownerPrefilter: Set<internal name>   // for constant-pool screening

Facts (per JAR, from Analyzer)  // computed once; detection reads them, no re-interpretation (done: BytecodeScanner.Facts)
  MethodFacts(class, method, sourceFile, List<CallSite>)

Detection (our tree, instead of DetectionStore)
  Detection(RuleNode, Site at, List<Value(paramIndex, IValue)>, List<Detection> children)
  Site(artifact, class, method, line, matchedSignature)   // identity, no string parsing later

Translate: Detection -> List<INode>       // walk + IContextTranslation, then Reorganizer, Enricher
Assemble:  Map<Site, List<INode>> -> Bom  // owner = Site.artifact, de-duplicate on (asset content, Site)
```

Order of work, one step at a time, each checked by `SampleSbomIT`, `ReproducibilityIT`, `KeycloakEndToEndIT` and the fixture baseline:

1. **Reproducible results (F1)**: done.
2. **Metadata version (F2)**: done.
3. **Analyze once, screen early (F3)**: done; phase A keeps the methods detection needs.
4. **RuleTable**: done in part. `RuleTable` indexes the root rules by method name and owner type; a call's candidates are looked up with its owner and supertypes, and the rule's `MethodMatcher` still decides, so matching is unchanged (`RuleTableTest` compares the table with a brute-force search over all rules). Keycloak: index 21 s → 18 s, total 24 s → 20 s, same CBOM. sonar-analyzer-commons stays: every `MethodMatcher` constructor calls `SetUtils`, and sonar-cryptography's rule classes construct them when the rules load, so only the upstream `Set.of` change removes it. Converting the whole rule graph into our own records is left for when the detection tree (next step) needs it.
5. **Our own detection tree and translation walk**: reproduce `ITranslator.translate`'s traversal over `Detection`, calling the context translators directly (needs a close reading of how `ITranslator.translate` attaches child nodes). Then remove `StoreAccess`, `ScanContext` and `InputFile`; the `Tree` marker stays while the two `JcaGCMParameterSpec` lambdas need it.
6. **In-memory assembly (F5)**: pass `Site`-keyed results to the assembler; JSON only as a cache; drop the UUID and prefix heuristics.
7. **JDK-only supertypes and cleanup (F4, F6)**: read JDK classes from `jrt:/`; move `com.ibm:rules` to test scope; stop attaching empty child stores.
8. **Object flow across methods (F7)**: done, in the object graph instead of the call index.

Step 7 is independent and low-risk; 4 to 6 change internals behind stable inputs and outputs.

## Backlog

Gaps and improvements beyond the findings above, moved here from the README on 2026-11-08.

- **Values derived from parameters.** Only values passed through unchanged resolve from callers. Values built from a parameter don't (`"AES/" + mode`, Keycloak's `SHAPasswordEncoder` with `"SHA-" + this.strength`), nor values passed in arrays (varargs, e.g. Keycloak's `SAMLEncryptionAlgorithms` enum). Constants returned by static, private and final methods do resolve (2026-11-09), as do arguments such a method returns unchanged; overridable methods don't, since an override may return something else. Values a constructor stores in a field from its parameter resolve from the constructor's callers (2026-11-10), also when the field is passed on (Keycloak's `Pbkdf2PasswordHashProvider`, commons-codec's `HmacUtils`). Carrying a recipe instead of plain provenance (concatenation with constants) would resolve the rest.
- **Fields merged over objects.** A field's values are those stored into it by any object, so every use of the field gets all of them, reported where each is chosen. For an enum or a provider class that's precise: each constant's line reports its own algorithm. For a registry it over-approximates: xmlsec's `JCEMapper` registers about 70 algorithms as `Algorithm` objects, and every API reading `jceName` through `translateURItoJCEID` gets all of them at each registration line, e.g. HKDF's `SecretKeySpec` gets the ciphers too. Variants an API rejects are dropped (below). Since a secret key has no properties, all secret keys of a JAR merge into one asset, which then depends on all their algorithms (41 in xmlsec). Following objects instead of fields (field values per allocation site) would make it precise.
- **Variants an API rejects.** A mapping method returning the names of a whole family (Keycloak's `JavaAlgorithm.getJavaAlgorithm`: RSA, ECDSA, EdDSA, HMAC and AES names) gives every call site all of them. Variants whose model the API can't create are dropped (`CryptoAssetModeler.fitsApi`: a `Signature`, `Mac` or `MessageDigest` modeled as another primitive, a secret key modeled as an asymmetric algorithm or a digest), and so are such values resolved from callers (2026-11-10). Other APIs aren't checked.
- **Argon2's parameters.** `Argon2Parameters.Builder` takes the variant (Argon2id, i, d) and the version, memory, parallelism and iteration counts across several calls on the builder; with a spec for it (its setters return the builder, `returnsReceiver`), constant parameters could be reported on the Argon2 node. Keycloak's come from its configuration at runtime. scrypt (`SCrypt.generate`, a static method) and bcrypt need specs the same way; sonar-cryptography's `Scrypt` model class exists but no mapper reaches it.
- **Bouncy Castle's FIPS API.** bc-fips has its own API (`org.bouncycastle.crypto.fips`, `org.bouncycastle.crypto.general`), which sonar-cryptography's rules don't cover; only its JCA provider is reached, through the JCA specs. Its algorithms aren't names but static fields of its classes, passed to operator factories: `new FipsAES.KeyWrapOperatorFactory().createKeyWrapper(key, FipsAES.KW)`, `FipsRSA.WRAP_OAEP.withOAEPParameters(...)`, `new FipsEC.DHAgreementFactory().createAgreement(key, FipsEC.DH.withKDF(FipsKDF.CONCATENATION.withPRF(AgreementKDFPRF.SHA256), ...))`. Keycloak's `keycloak-crypto-fips1402`, in the distribution (bc-fips itself is added by users enabling FIPS mode), uses these for AES key wrap (`FIPSAesKeyWrapAlgorithmProvider`, `BCFIPSEcdhEsAlgorithmProvider`), RSA 1.5 and OAEP key transport (`FIPSRsaKeyEncryptionJWEAlgorithmProvider`, with the `FipsRSA.WrapParameters` from its constructor) and ECDH-ES with the concatenation KDF; neither cryptid nor crypto-finder reports them. A static field of a class outside the scan already becomes a constant, its name (which sonar-cryptography's mappers use for `MLKEMParameters.ml_kem_1024`), so `createKeyWrapper(key, FipsAES.KW)` gives `"KW"`, but without its owner, and `KW` alone is ambiguous: specs for the operator factories need the owner kept with the name, and a names table from `FipsAES.KW` and the like to algorithms. Values built by calls, such as `FipsRSA.WRAP_OAEP.withOAEPParameters(...)`, aren't constants either way.
- **Provided and used algorithms.** Every link from a component to a crypto asset is `dependsOn`, so a library's implementations read as uses. CycloneDX 1.6 has `provides` for them: "a cryptographic library which implements a cryptographic algorithm. A component which implements another component does not imply that the implementation is in use." In Keycloak's CBOM about 1,700 of bcprov's 2,111 occurrences are in its JCA provider (`org.bouncycastle.jcajce.provider`), e.g. `AES$KeyGen`, which implements AES key generation, not Keycloak using it. Each JAR is interpreted on its own, so library findings describe what a library can do; a value chosen in the project's code is reported at the caller and linked to the caller's component. Target model: a finding in code implementing an algorithm is `provides` from its component; any other finding is `dependsOn`. Cases that are neither: a registry of supported algorithms (xmlsec's `JCEMapper`, about 400 occurrences), which xmlsec neither implements nor necessarily uses. Beyond the model: reachability from the project's entry points, to tell exercised uses from dormant ones, which needs dispatch through frameworks (CDI, `ServiceLoader`, Quarkus extensions) to be useful.
- **Dispatch precision.** A constant passed to `I.m` counts for every implementation of `m`, and static methods with the same signature in a subclass and its superclass are treated like overrides. At worst this adds assets.
- **Fixture gaps** (about 8 cases): values held in parameter objects (ML-DSA-44, ML-KEM-1024), the digest inside OAEP, DH key sizes from `BigInteger` parameters, GOST naming, SSL parameter arrays. The fixtures are written against Bouncy Castle's API up to 1.85, so the test dependency stays at 1.85, and upgrading it needs an adjustment (noted in `pom.xml`): with 1.86 or later, the ML-KEM and ML-DSA fixtures no longer compile (tried with 1.87 on 2026-11-28), as Kyber and BIKE already don't. `FixtureConformanceTest` reports each improvement; record it with `-Dfixtures.updateBaseline=true`.
- **Positions.** Multi-line `new X(...)` expressions report the statement's first line; classes without line tables (Bouncy Castle's release JARs) report no line; there are no column offsets. Emitting `symbol` (the enclosing method) and de-duplicating on it plus the bytecode offset would identify occurrences more robustly.
- **Memory and archives.** `JarCache` keeps every JAR open for the whole run and reads them with `java.util.zip.ZipFile`, skipping multi-release variants; smallrye-common-archive, with a bound on open archives and a more compact call index, would cut the peak (5.5 GB on Keycloak).
- **Shaded code.** Binaries include classes that sources JARs lack; keycloak-admin-cli shades keycloak-common, so its copies are reported as separate locations. Whether to attribute shaded code to the shading component or to the original library is open.
- **Work directory cache** (fixed 2026-11-26). Per-artifact CBOMs weren't invalidated when other artifacts of the SBOM changed, nor when cryptid itself did: a rebuilt cryptid reused the CBOMs of the previous build (all 548 Keycloak artifacts on 2026-11-09). They are now kept under a key of cryptid's version, build time and specs, the `--classpath` mode and all resolved JARs (`CacheKey`).
- ~~**Alternative calls merged.**~~ Done 2026-11-29: `Analyzer` records which calls with the same signature may run after which, over the method's control flow (`CallSite.ordered`, for the calls of specified APIs only), and calls of one API on one object in one method none of which may run after another are alternatives, one finding each (`CryptoEventDetector.alternative`), within `MAX_VARIANTS` with value variants first. Keycloak: webauthn4j's PS256, PS384 and PS512 each with its own digest, MGF1 and salt, and httpclient's NTLM RC4 as encrypt and decrypt, one asset each instead of one with both; nothing else changed, detection time as before.  All calls of one API on an object form one child event, as all calls of a rule formed one rule tree, whether they run one after another or on exclusive branches. webauthn4j's `SignatureUtil` calls `setParameter` with a different `PSSParameterSpec` in each branch of an `if` chain; the three are merged and translation keeps one, depending on order (SHA-256, without the SHA-384 and SHA-512 ones and the salts). Telling exclusive branches apart needs control flow: `Analyzer` could record which call sites can reach which, and calls of the same API that can't reach each other would be choices, one finding each. (An *argument* that may be one of several objects, e.g. assigned in a `switch`, already gives one finding per object.)
- **Values merged across branches.** Where branches meet, a local's values are merged, and two locals set together in each branch lose their link. Bouncy Castle's `OpenSSHPrivateKeyUtil.decryptOpenSSHV1` sets `keyLen` (16, 24 or 32 bytes) and `kind` (AES-CTR, AES-CBC, DESede-CBC or AES-GCM) in each branch of an `if` chain on the cipher name, then creates one `KeyParameter(keyIV, 0, keyLen)` and switches on `kind`. Every cipher gets all three sizes: right for AES by chance, but DESede is reported as 128, 192 and 256 bits where only 192 is real. Keeping such values correlated needs path sensitivity in `Analyzer`, e.g. analyzing each branch's state on to its uses (bounded, like the 16 variants) instead of joining at the merge point.
- **Object flow limits (F7).** Objects aren't followed through fields, into other JARs, or into overriding methods (callees are matched by exact signature). The limit of 4 calls away was removed on 2026-11-28 (roadmap step 3b). A returned object goes to all callers at the start of a path, so a factory's finding merges the events of all its callers.
- **Distribution.** A legal confirmation of the `org.sonar.plugins.java.api.tree.Tree` marker interface. (`NOTICE` and the JAR's `META-INF/THIRD-PARTY.txt` were added on 2026-11-09.)
- **Security levels** (from bc-java's generator, 2026-11-28). cryptid writes no `classicalSecurityLevel` or `nistQuantumSecurityLevel` (`AssetCollector` treats them as unsupported), though they are what a CBOM is mostly read for: the post-quantum migration. bc-java's `generateCbom` (`gradle/cbom.gradle`) fills them by these rules: post-quantum parameter sets take category and classical strength from the library's `PQCParameters` (ML-KEM, ML-DSA, SLH-DSA, Falcon, HQC, XMSS per digest); hybrids and composites (`MLKEM768-X25519-SHA3-256`, `MLDSA44-ECDSA-P256-SHA256`, X-Wing) take their ML-KEM or ML-DSA component's; the quantum-vulnerable schemes NIST IR 8547 deprecates (RSA, DSA, DH/MQV, the EC schemes, EdDSA, X25519/X448, ElGamal, SM2, GOST, SM9, SAKKE, BLS12-381, the discrete-log PAKEs) are category 0, with a classical strength only where the name fixes it (25519 and 256-bit GOST 128, 448 224, 512-bit GOST 256); an unrecognised algorithm gets no field, never a wrong 0. For cryptid this is a table of its own next to the specs, keyed by the asset's content (primitive, parameter set, curve) rather than its name. cryptid can do better than the name where it knows the key size (`KeyPairGenerator.initialize(2048)`), which bc-java leaves out for RSA, DSA and DH. bc-java also refuses to write a BOM whose security fields break the 1.6 schema's ranges (`nistQuantumSecurityLevel` 0 to 6, `classicalSecurityLevel` >= 0); cyclonedx-core-java's types don't check that.
- **Coverage of Bouncy Castle's lightweight API** (from bc-java's generator, 2026-11-28). *Superseded in part by the decision in roadmap step 3b (2026-11-28): specs cover the lightweight APIs applications actually call, not every primitive.* The specs name 169 `org.bouncycastle.crypto` APIs, maintained by hand, so a primitive a new release adds goes unreported without notice. bc-java's sweep decides what is an algorithm from the jar: a public, concrete class with a public constructor that implements a core primitive interface (`Digest`, `BlockCipher`, `StreamCipher`, `AEADCipher`, `Mac`, `Xof`, `Signer`, `DSA`, `BasicAgreement`, `RawAgreement`, `DerivationFunction`, `EncapsulatedSecretGenerator`, `AsymmetricBlockCipher`, `SP80090DRBG`), skipping `modes`, `paddings`, `encodings`, `params`, `io`, `util`; it is a generic construction instead when a public constructor takes another core primitive (`HMac(Digest)`, `CMac(BlockCipher)`; copy constructors don't count). Protocol-level constructions with no core interface come from a short table: J-PAKE, EC J-PAKE, SRP-6a, OWL, SM2 key exchange, HPKE, BLS12-381, Argon2, bcrypt, scrypt. A drift test could run the same sweep over a pinned bcprov, a test dependency read by reflection without running its code, and fail on each such class with no spec that isn't listed as excluded. Or, if the evaluation in *Facts read from the Bouncy Castle JARs in the SBOM* supports it, the same rule applied at analysis time to the Bouncy Castle JAR in the SBOM, giving specs for that version's primitives instead of a test.
- **Names and OIDs from Bouncy Castle's provider** (from bc-java's generator, 2026-11-28). bc-java takes OIDs and other spellings from the providers' `Alg.Alias.<Type>.<name>` entries. cryptid's `aliases` table (`SHA256WithRSAEncryption` to `SHA256withRSA`) and the enricher's OIDs are maintained separately. A test loading `BouncyCastleProvider` and `BouncyCastlePQCProvider` from a pinned bcprov could check that every alias of a service the specs reach resolves to a name the translators read, and that cryptid's OIDs agree with the provider's. As a test, nothing of bcprov runs when cryptid runs. The alternative is to read the registrations from the bytecode of the Bouncy Castle JAR in the SBOM (*Facts read from the Bouncy Castle JARs in the SBOM*), which also gives that version's names. *Names done on 2026-11-30 (roadmap step 4.3): the table is gone, and names come from the registrations of the providers in the SBOM and the JDK; OIDs not yet.*
- **Provisions from provider registrations** (from bc-java's generator, 2026-11-28). *Superseded in part by the decision in roadmap step 3b (2026-11-28): registrations serve as a name lookup for reached uses, not as a catalog of assets.* bcprov `provides` the assets whose occurrences detection happened to find in its code (499 on Keycloak), and 21 of its helpers implement no listed type (`CompositeMLKEMEngine`). bc-java lists what it provides from its providers' service tables. Those registrations are constant strings in the bytecode (`addAlgorithm("Cipher.AES", ...)`, `put(...)` in `ConfigurableProvider` and `AlgorithmProvider` classes), which cryptid already sees; read as an inventory, they would make a provider's `provides` complete, whether or not an occurrence is detected.
- **Reproducible CBOM metadata** (from bc-java's generator, 2026-11-28). `CbomWriter.metadata()` stamps `new Date()` and sets no `serialNumber`, and `ReproducibilityIT` normalizes the timestamp away. bc-java's CBOM is byte-identical per version: the serial number is a name-based UUID over the described purl, and the timestamp comes from `SOURCE_DATE_EPOCH`. For cryptid: a `SOURCE_DATE_EPOCH` override of the timestamp, and a serial number from the SBOM's own `serialNumber` and cryptid's version.
- **Facts read from the Bouncy Castle JARs in the SBOM** (2026-11-28). *Superseded in part by the decision in roadmap step 3b (2026-11-28): registrations serve as a name lookup for reached uses, not as a catalog of assets.* The specs are maintained by hand, and some of what they say each Bouncy Castle release states in its own bytecode, version by version. Since most frameworks and applications using crypto depend on Bouncy Castle, cryptid could recognize its JARs in the SBOM (bcprov, bcpkix, bcutil and their FIPS, jdk-range and relocated variants) and read those facts from that version, with the existing `Analyzer`, never by loading the classes. Checked on bcprov 1.86 (2026-11-28):
  - Provider registrations are calls with constant arguments: `AES$Mappings.configure` makes 202 `addAlgorithm` calls, with names such as `"Alg.Alias.AlgorithmParameters.2.16.840.1.101.3.4.2"` or `PREFIX + "$ECB128"` (a static final concatenated), and OIDs as static fields of `NISTObjectIdentifiers`.
  - OIDs are built in `<clinit>` by `new ASN1ObjectIdentifier("2.16.840.1.101.3.4")` and `branch("2")`, which a small model of those two would evaluate.
  - Lightweight algorithm names are constants: `AESEngine.getAlgorithmName()` is `ldc "AES"; areturn`.
  - Generic constructions show in constructor descriptors: `HMac(Digest)`.
  - Parameter sets are static fields built from constants: `MLKEMParameters.<clinit>` creates `("ML-KEM-512", 2)` and the others. Security categories aren't there: `PQCParameters` isn't in any released JAR yet.

  The specs already drift: Bouncy Castle 1.86 moved the ML-KEM and ML-DSA classes out of `org.bouncycastle.pqc.crypto.mlkem` and `.mldsa`. `MLKEMGenerator` and `MLKEMExtractor` went to `crypto.kems`, `MLDSASigner` and `HashMLDSASigner` to `crypto.signers`, and the parameter and key classes to `crypto.params`. The 17 spec entries for them (46 mentions of the old packages) match nothing in 1.86 and 1.87, the version Keycloak 26.8.2 ships included. Found on 2026-11-28 when trying the test dependency at 1.87: four of sonar-cryptography's fixtures stopped compiling, so it stays at 1.85. A moved class keeps its simple name, its interfaces and its constructor shapes, which discovery could match on.

  What bytecode can't state stays in the specs: which argument carries the algorithm, what a call does to an object, `returnsReceiver`, and constructions with no common interface. Each fact is researched before it replaces specs (roadmap step 3b, approaches 2 to 5): agreement with the specs, stability across versions, cost and caching, shaded copies, bc-fips. The same approach could later apply to other providers that register through `java.security.Provider`.
- **Not taken from bc-java's generator** (2026-11-28): loading and instantiating the analyzed JAR, which is right for a library's own build and wrong for third-party code; classifying by substrings of names (anything containing `RSA` is `pke`), which the API-driven model avoids; one opaque asset per JCA name (`SHA256WITHRSA`), where cryptid has RSA depending on SHA-256; and `executionEnvironment`, `implementationPlatform` and `certificationLevel` on every asset, which bytecode can't show.
- **Upstream changes to sonar-cryptography** that would remove the remaining workarounds: a value factory instead of the two `Tree`-typed lambdas in `JcaGCMParameterSpec` (drops the marker), `Set.of` instead of `SetUtils` in `MethodMatcher`, an `IScanContext` without `InputFile`, a public `DetectionStore` builder (the last three only matter to the test reference now).

## How this was measured

- Class inventory: every `.class` entry of the runner JAR, built with tree-shaking, mapped to the dependency JAR containing the same entry.
- External references: `javap -v` on this project's compiled classes (constant pools, descriptors, signatures).
- Rule statistics: a program walking `JavaDetectionRules.rules()` and `JavaReorganizerRules.rules()`.
- CBOM figures: Keycloak 26.8.2 runs on the tree-shaken JAR.
- Crypto-reference share: a byte search over Keycloak's 534 resolved JARs.

No SonarSource SSAL component was used or run.
