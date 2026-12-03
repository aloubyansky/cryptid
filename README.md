# cryptid

[![CI](https://github.com/aloubyansky/cryptid/actions/workflows/ci.yml/badge.svg)](https://github.com/aloubyansky/cryptid/actions/workflows/ci.yml)

cryptid generates a CBOM (Cryptography Bill of Materials) from an SBOM. Give it a CycloneDX SBOM of a Java application, and it resolves the JAR of every Maven component, analyzes their bytecode for uses of cryptographic APIs, and writes a CycloneDX 1.7 CBOM listing the algorithms, keys and protocols the application uses, where it uses them, and which component each belongs to.

- Works on binary JARs, so no sources are needed.
- Knows the JCA/JCE and JSSE APIs and Bouncy Castle's lightweight API: 515 API methods, described as data in [`crypto-api-specs.yaml`](src/main/resources/crypto-api-specs.yaml).
- Follows values through a method (constants, fields, string concatenation) and from callers to the crypto call, across JARs and through interfaces, and reports a value where it's chosen.
- Links each asset to the SBOM component it's found in.

A Keycloak distribution's SBOM (548 JARs, 88,000 classes) takes about 12 seconds on 16 cores and gives 608 crypto assets with 3,727 occurrences in 77 components (measured 2026-12-02; occurrences of key material are counted per key, see [Names of key material](#names-of-key-material)).

## Building

Requirements: Java 17 or later, and Maven 3.9.

cryptid uses modules of [sonar-cryptography](https://github.com/cbomkit/sonar-cryptography) (Apache-2.0) for its crypto model, which aren't on Maven Central. Install them into your local Maven repository once:

```shell
git clone --depth 1 --branch 1.7.0 https://github.com/cbomkit/sonar-cryptography.git
mvn -f sonar-cryptography/pom.xml install -pl java -am -DskipTests -Dspotless.skip -Dcheckstyle.skip -Dcyclonedx.skip
```

That build compiles against SonarSource's analyzers, which are under the Sonar Source-Available License (SSALv1). cryptid itself doesn't use or ship them, and they must not be added to it; see [Licensing](#licensing).

Then build cryptid:

```shell
mvn package
```

This produces `target/cryptid.jar`, a single executable JAR. [CI](.github/workflows/ci.yml) does the same on Java 17 and 21, caching the sonar-cryptography build; a manual run can include the end-to-end test.

## Usage

```shell
java -jar target/cryptid.jar app.cdx.json -o cbom.json
```

| Option | Meaning |
| --- | --- |
| `SBOM` | the input CycloneDX SBOM, JSON or XML |
| `-o`, `--output` | the CBOM to write (default: `cbom.json`) |
| `--work-dir` | a directory to keep each artifact's result in; reusing it skips artifacts analyzed before by the same build of cryptid, with the same resolved JARs and dependencies (default: none, nothing is kept) |
| `--rescan` | analyze artifacts again even if `--work-dir` has results for them; the new results are kept |
| `--threads` | threads resolving and analyzing artifacts (default: the number of CPUs) |
| `--application` | the application's own artifacts, searched for entry points, as `groupId:artifactId` with `*`, e.g. `'org.keycloak:*'`; repeatable (default: those with the SBOM metadata component's `groupId`, none if it has none) |
| `--entry-points` | a YAML file of entry points to add to those detected, each with `method` (`class#name(descriptor)`), `kind`, and optionally `exposure`, `address`, `authenticated` and `artifact` |
| `--no-reachability` | don't compute reachability: every finding is reported, of unknown reachability, without searching for entry points, e.g. for a set of libraries with no application; can't be combined with `--application` or `--entry-points` |
| `-h`, `--help` | show the options |
| `-Dquarkus.maven-resolver.repositories.<id>.url=<url>` | a Maven repository to resolve JARs from besides those in `~/.m2/settings.xml`, given to the JVM before `-jar`; repeatable with different ids, quoting an id with dots (see below) |

JARs are resolved from your local Maven repository and the repositories in `~/.m2/settings.xml`, Maven Central by default. Components that aren't Maven JARs, or that can't be resolved, are skipped and reported in the log. Nested components aren't resolved: a component bundled in another is analyzed as part of its parent's JAR, and its findings are the parent's; the content of a parent that isn't a Maven JAR, such as a WAR, isn't analyzed yet.

```text
INFO  Found 5 Maven components in sample-sbom.json
WARN  Can't resolve org.acme:missing:jar:1.0, it isn't analyzed: Could not find artifact org.acme:missing:jar:1.0 in central (https://repo.maven.apache.org/maven2)
WARN  Resolved 4 of 5 artifacts; the others, named above, aren't analyzed
INFO  Loaded 515 crypto API specs
INFO  Indexed 20925 calls between 4352 classes in 3626 ms; 1153 methods may contain crypto events
INFO  Call graph: 26034 methods, 49186 calls (24 through method handles), 8072 instantiations
INFO  Analyzed 4 artifacts (4352 classes), 0 reused from the work directory, 0 failed
INFO  2 of 4 analyzed components contain cryptographic assets
INFO  Wrote CBOM to cbom.json: 1386 findings in 2 components, total time 4s
```

Artifacts published to other repositories, e.g. Jenkins' on repo.jenkins-ci.org, need the repository in `~/.m2/settings.xml` or given to the resolver as `quarkus.maven-resolver.repositories.<id>.url`, quoting an id with dots. Using the id the artifacts were cached from lets the local copies be used as they are:

```shell
java '-Dquarkus.maven-resolver.repositories."repo.jenkins-ci.org".url=https://repo.jenkins-ci.org/public/' \
    -jar target/cryptid.jar jenkins.cdx.json -o cbom.json
```

WildFly needs two: Shibboleth's, for OpenSAML, and JBoss' public one, for builds such as `jakarta.servlet.jsp.jstl:3.0.1-jbossorg-1`:

```shell
java '-Dquarkus.maven-resolver.repositories.jboss-public-repository-group.url=https://repository.jboss.org/nexus/content/groups/public/' \
    '-Dquarkus.maven-resolver.repositories.shibboleth.url=https://build.shibboleth.net/maven/releases/' \
    -jar target/cryptid.jar wildfly.cdx.json -o cbom.json
```

Analyzing large SBOMs needs a few GB of heap; Keycloak's completes in 2 GB, not in 1.5 GB.

### The CBOM

The CBOM's `metadata.component` is the SBOM's root component. `components` lists every SBOM component with crypto assets, and the assets themselves. `dependencies` links each component to its assets: a component `dependsOn` the assets its code uses, through an API, and `provides` those it implements, such as Bouncy Castle's engines and JCA provider classes. An algorithm `dependsOn` the algorithms it uses, such as HMAC-SHA-256 SHA-256. Key material lists the algorithms it's for in `relatedCryptographicAssets`, as CycloneDX 1.7 models it, not in `dependencies`. An asset looks like this:

```json
{
  "type": "cryptographic-asset",
  "name": "SHA-256",
  "evidence": {
    "occurrences": [
      {
        "location": "commons-codec/commons-codec/1.17.1/org/apache/commons/codec/digest/Sha2Crypt.java",
        "line": 114,
        "additionalContext": "org.apache.commons.codec.digest.Sha2Crypt#sha2Crypt([BLjava/lang/String;Ljava/lang/String;ILjava/lang/String;)Ljava/lang/String;"
      }
    ]
  },
  "cryptoProperties": {
    "assetType": "algorithm",
    "algorithmProperties": { "primitive": "hash", "parameterSetIdentifier": "256", "cryptoFunctions": ["digest"] },
    "oid": "2.16.840.1.101.3.4.2.1"
  }
}
```

An occurrence's `location` is the artifact path (`groupId/artifactId/version`) followed by the source file, as recorded in the class file. `line` is missing when the class has no line numbers. `additionalContext` is the method called there: the crypto API, or, where the value comes from a caller, the method the caller passes it to (here, `Sha2Crypt.java` line 114 calls `sha2Crypt` with `"SHA-256"`).

Names and identifiers come from CycloneDX's registry of cryptography definitions where it has them: `algorithmFamily` is the family of the algorithm's name, or the one whose variants' naming patterns match it (`AES` for `AES-128-CBC-PKCS5`), and a curve is written as `ellipticCurve` with the registry's identifier (`secg/secp256r1`). A name or curve the registry hasn't, e.g. Bouncy Castle's Kalyna, has no family, and the curve stays in `curve`, which 1.7 deprecates. When provider resolution consulted the JDK's providers, `metadata` names that JDK in `cryptid:providers:jdk`.

#### Names of key material

Key material for an algorithm is that algorithm's: the algorithm is part of what the material is, so an RSA key and an EC key of equal type and size are two components, each with one `relatedCryptographicAssets` link to its algorithm. It's named by its material type and the algorithm, e.g. `secret-key@AES-256`, `public-key@RSA-2048`, `initialization-vector@AES-128-CBC`; material sonar-cryptography gives no type is named by its own name instead, e.g. `key@RSA-2048`. Material for no known algorithm, e.g. a salt, keeps sonar-cryptography's name with the bom-ref appended, e.g. `salt@<bom-ref>`. So what follows the `@` is the algorithm's name when the material is for a known algorithm, which is then its first `relatedCryptographicAssets` link, and the component's own bom-ref otherwise; a reader should take the algorithm from the link, not parse it out of the name.

CycloneDX's key example (`CBOM/Key` in CycloneDX's bom-examples) names the key `RSA-2048`, exactly like its algorithm. We don't follow it there, decided 2026-12-02:

- a key and its algorithm would be one name, and the same line would report `RSA-2048` twice, once as the algorithm and once as the key;
- a public and a private key for one algorithm would be one name, and so would a key and an IV for one AES-CBC;
- the material type would leave the name, and a `secret-key` and an `initialization-vector` would differ only in their properties;
- a tool grouping components by name would merge keys into their algorithms.

The spec doesn't ask for the example's name: `name` is free text and the `bom-ref` identifies a component. `<type>@<algorithm>` keeps the `what@which` form the other material has. Two keys of one type for one algorithm with different sizes share a name; their bom-refs differ, and algorithm names mostly carry the size.

Occurrences of key material are counted per key, not per call. When sonar-cryptography reports one call as giving keys for several algorithms, none of which is the most specific, each of those keys has the call as an occurrence: the call's uncertainty moves from the links of one key to the number of keys. So key material's occurrences grew when keys were split by algorithm (2026-12-01): Keycloak's from 337 to 419 and Jenkins' from 96 to 159, for the same calls. A key pair is two keys, a `public-key` and a `private-key`, each with the key pair generator's call as an occurrence (since 2026-12-02: Keycloak's key material from 419 occurrences to 452, Jenkins' from 159 to 171). Numbers of occurrences measured before then aren't comparable for key material; algorithms' are unchanged.

#### Sizes

A size is stated only where the code gives it, in the name, e.g. `AES-256`, and as the `parameterSetIdentifier`. Where it doesn't, the asset has no size: `Cipher.getInstance("AES/GCM/NoPadding")` is `AES-GCM`, as a cipher's size is its key's, and `KeyPairGenerator.getInstance("RSA")` without `initialize` is `RSA`, as its size is its provider's default. sonar-cryptography's enricher adds a default key length to any JCA AES (128), DES (56), DSA (2048), DH (3072) and RSA (2048) without one, whatever the API, and its model fixes some ciphers' block sizes, e.g. AES's 128 and DESede's 64, which its output writes as the `parameterSetIdentifier` of an algorithm without a key length; cryptid takes both out (since 2026-12-02). A cipher with a key whose size the code gives has that size, e.g. `AES-256-GCM` for a key from `KeyGenerator.init(256)` passed to `Cipher.init`, or from `new SecretKeySpec(bytes, 0, 16, "AES")`, also when a helper returns the key (since 2026-12-03). That holds for a cipher created by a helper the caller passes the name to, e.g. Jenkins' `Secret.getCipher`, with that caller's key. Not yet: a key's size from a byte array's length.

#### Links per occurrence

CycloneDX links components, not occurrences: an occurrence has a location and a `bom-ref`, but neither `dependencies` nor `relatedCryptographicAssets` can point from or to it. So an asset's links are the union over its occurrences. A generic asset occurring in many places, each with its own links, says it may have any of them. Key material no longer does: a key is its algorithm's (see above). On Keycloak, before that, one `secret-key` had 142 occurrences and linked 53 algorithms, while 124 of its occurrences were for exactly one.

The approach planned for this ([roadmap](docs/roadmap.md), step 5.3) splits assets by what they're linked to: an asset is identified by its name, its properties and its links, so a secret key for AES and one for HMAC-SHA-256 are two components, each with its own occurrences and links. It's plain CycloneDX, readable by any tool. On Keycloak it makes 656 components of 523, `secret-key` 39 of them. [cyclonedx-occurrence-links.md](docs/cyclonedx-occurrence-links.md) describes the limitation and the options, for a discussion with the CycloneDX CBOM community.

#### Reachability

Reachability is computed unless `--no-reachability` is given: entry points are detected in the application's artifacts (`--application`) and added to those supplied (`--entry-points`), the call graph is walked from them, and every occurrence is reached or not. A run that finds no entry point fails, naming the three options, rather than report reachability it couldn't compute (since 2026-12-03; before, it reported every finding as unknown). CycloneDX has no field for this, so it's written as properties:

- each occurrence has a `bom-ref`, `<asset bom-ref>/occurrence/<n>`;
- an asset has `cryptid:reachability`: `reached` if any occurrence is, `not-reached`, or `unknown` with `--no-reachability`;
- for each reached occurrence, a `cryptid:reached` property: its `bom-ref`, the number of entry points reaching it, and the first one, as `kind address` (`http GET /realms/{realm}/...`), or `runtime` when only the runtime reaches it, e.g. in a bean's constructor;
- `evidence.callstack` of a reached asset is a shortest path from an entry point to it, innermost frame first;
- `metadata` has `cryptid:reachability` (`computed`, or `unknown` with `--no-reachability`) and `cryptid:reachability:entry-points`, a count per kind, exposure and source.

A virtual call reaches the implementations of the classes instantiated in reached code, or by the runtime: beans, service providers, the classes declaring entry points. Reflection, other than service loading, isn't followed.

### Limitations

- Only Java bytecode, and only the APIs in the specs (JCA/JCE, JSSE, Bouncy Castle). Other libraries, such as Google Tink or Conscrypt, need spec entries.
- Values computed from a parameter (for example `"AES/" + mode`) aren't resolved. Constants returned by static, private and final methods are, and by methods a call dispatches to by the class its receiver's objects are.
- A field's value is resolved per object: what a constructor, a setter or a factory stored in the objects the field is read on, located where it was chosen, through maps by contract (`map-contracts.yaml`, a lookup with a constant key gives that key's entry), getters, builders returning their receiver, and the objects callers in any JAR call a method on. A read on objects only an opaque call returns, such as a lookup with a key from a document, gives nothing; the run logs how many there were. See [heap-abstraction.md](docs/heap-abstraction.md).
- Crypto objects are followed between the methods of one JAR, as many calls away as they go, through arguments and return values, but not through fields or into other JARs.
- A provider's own occurrences that only a JDK callback reads, such as a Bouncy Castle key generator's algorithm name, are reported only where a reached JCA use resolves to the provider's class, through the provider's registrations read from its JAR. Without entry points they're all reported. Which provider serves a use without a provider argument isn't read from the code's installs yet: every analyzed provider registering the name counts. See [provider-resolution.md](docs/provider-resolution.md).
- Calls of one API on an object in exclusive branches, for example `setParameter` with a different `PSSParameterSpec` in each branch of an `if` chain, are alternatives: one finding each, within the 16 findings a call may give, values coming first. An argument that may be one of several objects gives one finding per object too. Values set together in each branch (two locals assigned in each branch of an `if` chain) still lose their link where the branches meet.
- Where a value can be one of several constants, each one is reported, since the analysis doesn't follow branches.
- Certificates aren't reported.

## Testing

```shell
mvn package         # unit tests
mvn verify          # plus integration tests that run the JAR on sample SBOMs
mvn verify -Pe2e    # plus the Keycloak end-to-end test (resolves 548 JARs, needs about 8 GB)
```

The tests include:
- sonar-cryptography's own Java test files, compiled and checked against a baseline (`FixtureConformanceTest`);
- a comparison with sonar-cryptography's rule-based detection, which the specs were exported from (`PipelineEquivalenceTest`);
- reproducibility across runs (`ReproducibilityIT`).

## Project layout

| Package (`io.github.aloubyansky.cryptid`) | Contents |
| --- | --- |
| root | the CLI (`GenerateCbomCommand`), SBOM reading, artifact resolution, CBOM assembly |
| `scan` | `BytecodeScanner`: analyzes a JAR, in two phases (an index of calls across all JARs, then detection); `RegistryTables`, `ProviderResolution`: tables read from the analyzed JARs, and reached JCA uses resolved to providers' classes |
| `model` | `CryptoAssetModeler`, `AssetAssembler`: turn detected events into crypto assets |
| `detection` | `CryptoEventDetector`, `CryptoObjectGraph`, `CryptoEvent`: crypto objects and the calls on them |
| `spec` | `CryptoApiSpecs`, `CryptoApiMatcher`: the API specs and matching calls to them |
| `bytecode` | `Analyzer`: the abstract interpretation of bytecode, of a JAR's methods or of the closure of some of them; `Heap`, `ObjectCalls`: objects, fields per object and maps by contract; `Flow`: argument values for detection; `Hierarchy`: the class table; `CallGraph`: the calls between all methods; `DemandCallIndex`, `Callers`: values passed in from callers, found through the call graph and interpreted on demand; `ProviderRegistrations`, `JdkProviders`: providers' JCA registrations, from the analyzed JARs and from a JDK's runtime image |

The specs in `src/main/resources/crypto-api-specs.yaml` were first exported from sonar-cryptography's Java detection rules by `RuleSpecExporter` (test sources) and are now hand-maintained, with corrections and additions such as xmlsec's `XMLCipher`. `RuleSpecDriftTest` checks that the file is canonical (sorted by `api`, no duplicates, the mapper's layout), that every API method the rules match has an entry, and that every entry differing from the rules says why in its `correction`, and reports additions and corrections in `target/spec-drift-report.txt`, with the rules' export in `target/crypto-api-specs-exported.yaml` for a diff. Tables in its `names` section translate names the translators don't read: a value's `names` table is a closed vocabulary, dropping what isn't in it; its `aliases` table gives other spellings, matched ignoring case and keeping other names. A value with `registered`, e.g. `registered: Signature`, takes for a name the translators don't read another name of the same JCA service, as the providers in the analyzed artifacts and the JDK register it: Bouncy Castle's `SHA256WithRSAEncryption` becomes `SHA256WITHRSA`, and `SHA256withRSAandMGF1` `SHA256WITHRSASSA-PSS`. A table in its `registries` section is read from the analyzed code instead: the spec names the map a library fills and the fields of what it stores, and says how the entries become names, e.g. the W3C XML Encryption URIs from xmlsec's `JCEMapper`, read from whatever analyzed artifact has the class. `src/main/resources/map-contracts.yaml` gives the contracts of the JDK's maps, which object flow follows. An API with `returnsReceiver` gives a result standing for the object it is called on: a builder's `setProvider` returns the builder, and `KeyGenerator.generateKey()` a key carrying what the generator was given. An API with `model` is modeled by a node of cryptid's own (`OwnModels`) instead of sonar-cryptography's translators, for algorithms they don't model, such as Argon2.

More detail:
- [Architecture](docs/architecture.md): the pipeline, input and output, integration with sonar-cryptography, what the JAR contains;
- [Detection redesign](docs/detection-redesign.md): the specs and object model, and the migration to them;
- [Design review](docs/design-review.md): findings, the refactoring plan and the backlog;
- [Heap abstraction](docs/heap-abstraction.md): fields per object, maps by contract, registries read from the analyzed code, and why it's built in cryptid rather than on a framework;
- [WildFly benchmark](docs/wildfly-benchmark.md): what cryptid reports on a WildFly server and what it misses: APIs without specs, values not followed, Elytron's own algorithms, classes created by reflection, configuration, and parents cryptid can't analyze;
- [Provider resolution](docs/provider-resolution.md): providers' registrations read from bytecode, and reached JCA uses linked to the classes serving them;
- [Reachability design](docs/reachability-design.md): what a complete CBOM needs and what cryptid covers of it, and marking findings as reached from the application's entry points, which the CBOM has since 2026-11-27 (see [Reachability](#reachability) above).

## Licensing

cryptid uses these modules of sonar-cryptography 1.7.0 (Apache-2.0): `com.ibm:java` (context translators, reorganizer rules), `engine` (value and context model), `mapper`, `enricher` and `output`. `crypto-api-specs.yaml` is derived from its Java rules and carries its attribution. The test resources include 129 of its Java test files, with its license and notice (`src/test/resources/sonar-cryptography-fixtures/`).

No SonarSource analyzer is used or shipped. sonar-java, sonar-python and sonar-go are under SSALv1, whose terms exclude, among others, using artificial intelligence technology with them. sonar-cryptography's parent POM makes them dependencies of every module, so `pom.xml` excludes them explicitly. Two SonarSource libraries under LGPL-3.0, `sonar-analyzer-commons` and `sonar-plugin-api`, are test dependencies only, for the rule-based reference.

The JAR contains one class in a SonarSource package name, the empty interface `org.sonar.plugins.java.api.tree.Tree`. It's this project's own code, needed by the tests that run sonar-cryptography's rules.

cryptid is licensed under the [Apache License 2.0](LICENSE); [NOTICE](NOTICE) lists what it derives from sonar-cryptography. The JAR contains both, as `META-INF/cryptid/LICENSE` and `META-INF/cryptid/NOTICE`, and `META-INF/THIRD-PARTY.txt`, the libraries it bundles with their licenses, generated at build time by the license-maven-plugin.
