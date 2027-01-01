# Roadmap

What's next, and everything still open. This is the only list: other documents say why and how, and link here for what's left.

**The goal**, agreed 2026-12-28: for the cryptography an application can reach, the CBOM is complete and correct, and says so when it can't know.

**Rules of this list**

- An item is here once, with an ID that doesn't change. Done items are removed: git has the record.
- A decision that accepts less accuracy adds a row to [Accuracy](#accuracy).
- What common code of other programs does counts too, not only the applications checked: an example goes into `CommonCodeTest`, disabled if it isn't followed yet.
- An accuracy item isn't started until it's known how many reached uses it should fix ([quality plan](quality-plan.md)). An example isn't enough.
- A step is checked by the build with `-Pe2e` and a comparison of the Jenkins, Keycloak and WildFly CBOMs, each difference reviewed. More than 10% on Keycloak's run time is agreed before it merges.

## Next

Proposed from the [ranking](quality-plan.md#the-ranking-2026-12-29) of errors by cause over Jenkins, Keycloak and a sample of its dependencies.

1. **APIs without specs**: XML signatures (A6), OCSP (A2) and the default TLS (A5), 3 or fewer each.
2. **What runs and is marked not reached**: what Jenkins' views call (R2), 8 places with XStream's and winstone; what else Quarkus creates (R5), 8 uses.
3. **The value analysis made easier to follow** (S1): [all its mechanisms stay](quality-plan.md#which-mechanisms-are-needed-measured-2026-12-29), so by how they're laid out.
4. **Calls marked reached that never run** (R6), 18 of 100 sampled: the libraries not shipped first.
5. **Sizes** (P4, P23), 16 places, and names in our terms (P22, P24), on the simplified code.

What a reader of the CBOM gets (C1 to C3) has no place in the ranking, as nothing scores it. The rest of [Accuracy](#accuracy) is on hold: it fixes few of the places reviewed, or none.

## Accuracy

Not in order: [Next](#next) gives it. *Pinned by* names a test that shows the gap; a disabled one states the precise result and is enabled when it's done. A run counts in its log what it leaves out for P1 and for names an API rejects: `Left out in this run: …`.

### Values, objects and what is stated of them

| # | What's lost | Example | What it takes | Pinned by |
| --- | --- | --- | --- | --- |
| P1 | Which size goes with which name (D18). An object with several names, or what a generator initialized again makes, is given no size. One with a single name is given all its sizes, **also wrong ones**, set for another name in a finding of its own | Without a size: Elytron's `SelfSignedX509CertificateAndSigningKey:367`, `DSA` on WildFly. Wrong: `DSA-256` there on Keycloak, `RSA-256` at Elytron's `CredentialStoreCommand:617` and `:894`, 256 being meant for `EC`; `DESede128-CBC` and `DESede256-CBC` at Bouncy Castle's `OpenSSHPrivateKeyUtil`, where the trees gave `DESede-CBC`. Likewise a name and a size kept in two objects passed together, where other callers pass others of the same classes: `gen(new Name("AES"), new Size(256))` and `gen(new Name("Blowfish"), new Size(128))` give `AES-128` and `Blowfish-256`, too, as inputs are told apart by class | Pairing values chosen together: a value records the parameters that select it (`AVal.selectors`), the finding ignores them; for branches, which branch set it. First of this list, as it's the one giving wrong results | `StatedAssetsTest.sizesArePairedWithTheNamesChosenWithThem`, `CommonCodeTest.sizesOfTheObjectsNamingTheAlgorithms`, `sizesOfObjectsPassedTogether` (disabled) |
| P3 | Whether an array's elements are all used or one of them is | `setEnabledProtocols` with TLS 1.2 and 1.3 is as code choosing one of the two | Options that hold several values; the elements told from a choice by where they're stored | |
| P4 | Lengths of arrays | `new SecretKeySpec(new byte[32], "AES")` has no size; IVs and salts likewise: 6 reached places on Jenkins, 1 of 73 sampled in Keycloak's dependencies | Following an array's length as a value | `StatedAssetsTest.aKeyOfAnArraysLength` (disabled) |
| P5 | A lookup by what a method's callers pass isn't followed up to them: all the table's rows are given, though a caller may pass a constant; a map in another artifact's static field, looked up directly, gives only its cause | A helper `algorithm(String id)` over a constant table, called with constants | Resolving a pending key at each caller | |
| P6 | Objects aren't followed into other artifacts, and of several routes a value comes down only the first is | A helper in another JAR setting a generator's size: `AES` instead of `AES-192` | Detection asking the program for a method's interpretation, whatever its artifact | |
| P9 | The place of a value that isn't the algorithm's name | Keycloak's `EphemeralKey:44` chooses the curve `secp256r1`: `EC-secp256r1` is reported at `KeyUtils:88`, which names `EC` | More than one place for an asset, each saying what is chosen there | |
| P10 | A shared creator's sizes are those of the callers that say one | `AESEngine.newInstance` is `AES-128` for Frodo's caller, other callers' keys being unknown | An unknown size as an alternative among known ones | |
| P11 | An ephemeral key agreement | `ECDHE` in a cipher suite is `ECDH` | IANA's list of suites instead of sonar-cryptography's | |
| P13 | `KMAC`'s copy constructor is a hash | `new KMAC(other)` | Its spec's context corrected, two test baselines | |
| P14 | What isn't cryptography, or is only possible | Bouncy Castle's `NullDigest` is `unknown` in about 20 places; cryptacular's every cipher with every mode | A spec saying it's none; for cryptacular nothing is wrong, only much | |
| P16 | The object a getter returns that could be overridden, whether or not anything overrides it | CXF's WS-Security suites from WSS4J's `AlgorithmSuite.getAlgorithmSuiteType()`: 20 occurrences on WildFly are `unknown`. Calls on `this` are followed where only one implementation exists in the program (`Calls.only`), and on `this` or a parameter by the class of the object the callers pass (`MethodInputResolver`, `GivenValues`). Not where no caller knows the object, as with one from a registry, nor for the arguments of a call in a caller, `digest(c.alg())` | The objects the program creates of the class as inputs where no caller knows the one given ([sketch](design-modelling.md#sketch-a-method-interpreted-for-what-its-given-2026-12-30-first-part-built)) | `PackagingTest.rowFromAGetterThatCouldBeOverridden`, `CommonCodeTest.nameACallerAsksItsObjectFor` (disabled) |
| P17 | Maps whose values are strings, not objects | `m.put("alg", "SHA-256")`, then `getInstance(m.get("alg"))`: `unknown`, even for a constant key | `Heap.put` keeping constants, too: `Store.ToMap` has the value whole, only its objects are kept | `CommonCodeTest.nameFromAMapOfStrings`, disabled |
| P18 | A call whose receiver's class is only partly known isn't resolved at all | `b ? new Sha() : lib.wrapped()`, then `x.alg()`: no name | Following the known classes, and saying the rest is open | `localDispatchOnPartlyKnownReceiverStaysOpen` |
| P19 | A builder's setter declared to return an interface | whether it returns its receiver depends on what was asked before | Settling it as for exact methods | |
| P20 | Names an API rejects, for other APIs than the JCA's and secret keys | a name from a table of all kinds given to a Bouncy Castle builder | The specs saying what kind of algorithm an API takes | |
| P21 | What is chosen by a call on a library's constant | bc-fips' `FipsEC.DH.withKDF(…)`, `WRAP_OAEP.withDigest(SHA256)`: 3 of the reference's misses, in `keycloak-crypto-fips1402` | Those calls as contracts | the reference's baseline |
| P22 | The segment size of CFB and OFB | `AES/CFB8/NoPadding` is `AES-CFB`: 2 reached places on Jenkins | The number `JcaModeMapper` splits from the mode's name carried into ours | the exact names in Jenkins' reference |
| P23 | What is done with an object kept in a field, in another method than the one creating it | the SQL Server driver's `SecureStringUtil`: its cipher's IV isn't reported, nor its key's size; the size of Jenkins' `DefaultConfidentialStore` key | Fields followed as routes for objects | Jenkins' and the dependencies' references |
| P24 | Names not in our terms | `HMACRIPEMD160`, Elytron's `SHA-512-256` | Aliases in the catalog | the dependencies' reference |
| P26 | Why a key store's format isn't known, at 5 reached places | MySQL's `ExportControlled$SslContextBuilder:520`, `:521`, `:578` and `:579`, a field holding the JDK's default type or what a caller gives, and Elytron's `ElytronXmlParser:3566`: neither a format nor a cause. Not traced | | |
| P27 | A name built by an operation that isn't folded | `new StringBuilder("SHA-").append(224)`, `String.format`, `replace`: `unknown`, also with constants only | Fold them, as `+` and `toUpperCase` are. Names put together from what callers pass are evaluated for each caller since 2026-12-31; it changed none of the 3 to 5 reached `unknown`s expected, such as PostgreSQL's SCRAM on Keycloak, not traced yet | `CommonCodeTest`, 1 disabled |
| P28 | A name the program passes through a method of a JDK interface | `Consumer<String> c = new Hash(); c.accept("SHA-256")`: `unknown` in `Hash.accept`. Reached uses not counted | Calls naming a JDK interface's method kept as callers of its implementations, at least where the receiver's class is known | `CommonCodeTest.namePassedThroughAJdkInterface`, disabled |
| P31 | A constant stored into a field and then overwritten stays | `c.alg = "MD5"; c.alg = "SHA-256";`: both | The order of the stores within a method, on [fields kept with their object](design-modelling.md#sketch-fields-kept-with-their-object-d26-agreed-2026-12-30) | `CommonCodeTest.nameOverwritten`, disabled |
| P34 | An object made in a helper is one object for all its callers | jose4j's `CipherUtil.getCipher`: what one caller does with its `Cipher` counts for the others'. Until fixed, an initialization vector given to it outside the helper is said to be for an unknown algorithm where the callers' names come from fields (`Finding.shared`) | [Scopes](design-modelling.md#scopes-what-a-call-gives-for-what-its-given-agreed-2026-12-30): a result per call. After part 5 of step 4 | `CommonCodeTest.nameOfAnObjectMadeInAHelper`, disabled |
| P35 | `this` in a method is taken for any subclass's object, also of one that overrides the method and so never runs it, unless by `super.m()` | `Label extends Algorithm` overriding `digest()`: its `MD5` is reported for `Algorithm.digest()`. Likewise what such a subclass gives the constructor counts for a getter it overrides, also when another object is passed: `Old() { super("x"); }` adds `x`. How often it happens isn't counted | `ThisOf` leaving out classes that run another method (`Calls.runOn`), but for `super` calls | `CommonCodeTest.namesOfSubclassesOverridingTheMethodOfThis`, disabled |
| P36 | What a method stores when interpreted for the class of the object it's given isn't applied | `init()` doing `kept = alg()` with `alg()` overridden: `kept` is `unknown`, though each object's class is known. At most 1 place on Jenkins, 10 on Keycloak and 15 on WildFly, reached or not, counted by values lost in a method returning nothing; 5 of them on both are JGroups' key exchange | Applying these stores by the local or global rule of [scopes](design-modelling.md#scopes-what-a-call-gives-for-what-its-given-agreed-2026-12-30): into the object given, kept with it. With P31 | `CommonCodeTest.nameKeptFromAGetterThatIsOverridden`, disabled |
| P37 | What a lambda captures isn't followed into it, nor the object a bound method reference is called on | `digest(() -> name)`, `digest(conf::alg)`: `unknown`, though the caller passes a constant for `name`. How often it happens isn't counted | `LambdaClass` saying which of the method's parameters are captured, and their values as part of the input | `CommonCodeTest.nameFromALambdaCapturingIt` states today's result |
| P38 | The class of an object a method takes from a field, a list or an array, not from its caller directly | `new User(new Sha()).use()`, calling `alg()` on the field the constructor sets; `for (Named n : list) digest(n)`; `all(new Named[] { new Sha() })`: the names of every implementation. It matters beyond that caller: a single one that doesn't know its object leaves those of all callers untold apart, as it may pass any. So of the questions about objects given, 10 of 52 on Jenkins, 49 of 188 on Keycloak and 102 of 300 on WildFly have only some objects known, and 41, 119 and 155 none | The objects a field, a collection or an array holds as inputs, kept with the one holding them. After P31 | `CommonCodeTest.nameFromAnObjectKeptInAField`, `nameFromAnObjectInAList`, `nameFromAnObjectInAnArray`, disabled |
| P39 | The class of an object given doesn't decide branches | `n instanceof Sha ? "SHA-256" : "MD5"`: both names, whatever is passed | `instanceof` decided where the classes given are known, as branches on constants are | `CommonCodeTest.nameChosenByClass`, disabled |
| P41 | Which caller gives which name, and whether it's reached. What all callers give is merged at the call, those never reached included | `digest(Named n)` given a `Sha` by reached code and an `Md` by code that isn't: both names, reached. How often it happens isn't counted | Reachability of the callers noted with what each gives | `CommonCodeTest.nameOfAnObjectGivenByWhatNeverRuns` states today's result |
| P42 | The digest of WebAuthn's three RSA-PSS signatures on Keycloak | webauthn4j's `SignatureAlgorithm:56` to `:58` say `RSA-PSS` without the digest. Not traced | | |
| P43 | Implementations in another JAR than the interface's are said to be possible, but not listed, where the object passed isn't known | The library's `Digests.of(Named n)` given an object from a list: the library's own `MD5`, open, without the application's `SHA-256`. On Jenkins, Keycloak and WildFly it's 5 getters at most, none of an algorithm's name | What they return asked for as other methods of another JAR are | `PackagingTest.implementationTheLibraryDoesNotKnow` states today's result |
| P44 | What a clone holds isn't known | `c = c.clone()`, then `c.alg()`: `unknown`, though the original's name is known; it isn't left out unsaid | `Object.clone` giving an object with the fields of the one it's called on | `CommonCodeTest.nameOfAClone`, which expects the `unknown` |
| P45 | A name set in a method of an object by code that never runs isn't reported at all, where the crypto call itself is reached | `Conf c = new Conf(); c.weak(); digest(c)` in unreached code, `digest` also called by reached code: no `MD5`. Passed to the constructor instead, `new Conf("MD5")`, it's reported there, as not reached. How often it happens isn't counted | The name reported at the call that never runs, which the heap has among what the object is given (`ProgramHeap.given`, D28) | `CommonCodeTest.nameSetByWhatNeverRuns`, disabled |
| P46 | What's in a map the JDK makes with its entries: `Map.of`, `Map.ofEntries`, `Map.copyOf`, `Collections.unmodifiableMap` | `Map.of("a", new Md("SHA-256")).get("a").alg`: `unknown`, where the same table made with `new HashMap` and `put` gives `SHA-256`. The three applications have hundreds of classes calling these; how many crypto calls get their name so isn't counted | The calls in `map-contracts.yaml`: one creating a map, with its keys and values, and one giving a view or copy of another. Nothing can be put into them later. | `CommonCodeTest.tableOfAnImmutableMap`, disabled |
| P48 | What a getter gives on an object whose class isn't known, if it may be overridden, though the program has only one | `digest(s.get())` calling `c.alg()`: the names any `Conf` is given, and `unknown` beside them. jose4j's `ContentEncryptionKeyDescriptor.getContentEncryptionKeyAlgorithm` has no other either, and gives an `unknown` at `EcdhKeyAgreementAlgorithm:153` and `WrappingKeyManagementAlgorithm:77` on WildFly | Following the only method the program has for the call, as classes outside the analyzed ones aren't assumed; for several, all of them | `CommonCodeTest.objectsPassedBesideAnyOther` expects the `unknown` |
| P50 | The name of an enum constant, `toString()` or `name()` | `digest(Alg.SHA256.toString())`: every name the methods on the way could choose, in place of one. Keycloak's `DPoPUtil:463` and `DPoPGenerator:83` pass `PS256.toString()` and get SHA-256, SHA-384, SHA-512 and SHAKE256, where only the first is right | `name()` of a known constant as its field's name; `toString()` too, unless its class overrides it | `CommonCodeTest.nameOfAnEnumConstant`, disabled |
| P51 | A name chosen by a `boolean` a caller passes | `of(boolean strong)` called with `true`: both names, at the choice, in place of `SHA-256` at the caller. Tried: 74 entries on Jenkins and Keycloak and 98 on WildFly move to the caller, none reached, in the same time | `boolean` among the types `Site.isResolvableType` and `ConstantInputResolver.namesChoice` follow | `CommonCodeTest.nameChosenByABoolean`, disabled |
| P52 | The row of a table a caller's constant key picks | `of(String uri)` with `getInstance(TABLE.get(uri).alg)`, called with `"u1"`: every row's name, in place of one. 2 of the 14 such calls on Keycloak have callers with known keys, and 11 of 31 on WildFly, all in xmlsec and its users; each has callers with unknown keys, too, so the other rows stay | The method interpreted with the key gives the row already; `Flow` asks for that only where the value has constants of its own, not where it's read from a field | `CommonCodeTest.rowOfACallersKey`, disabled |
| P53 | A name an object gives, passed to a helper | `void use(Conf c) { of(c.alg()); }` given a `Sha` only: the names of every `Conf` the program has, as if known. The same for a method of `this` in a superclass, `hash() { of(alg()); }`. Where `use` makes the crypto call itself, it's right | What a call passes valued for what its method is given, as the crypto call's arguments are. Done for every call, tried, it takes twice the time on WildFly and adds about 200 `unknown`s on Keycloak and WildFly each, not traced: part of one walk for objects and constants (step D) | `CommonCodeTest.nameOfAnObjectPassedToAHelper` and `nameOfThisPassedToAHelper`, disabled |
| P54 | Which constant is given together with which object | `of(Conf c, String kind)` using `c.alg()` for `"own"` only, called with a `Sha` and `"own"`, and with an `Md` and `"default"`: `MD5`, too. It would change no name on Jenkins, Keycloak and WildFly | Inputs of both, from one walk (step D) | `CommonCodeTest.objectAndConstantGivenTogether`, disabled |

### APIs without specs

| # | API | Known so far |
| --- | --- | --- |
| P12 | Protocols and suites set on `SSLSocket`, `SSLEngine` and `SSLParameters` | only `SSLServerSocket`'s suites are seen |
| A2 | OCSP and certificates signed by name from a key | Keycloak's OCSP and certificate providers |
| A3 | Argon2's parameters, scrypt | the variant, memory and iterations are set on a builder |
| A4 | Elytron's own password algorithms | bcrypt, SHA crypt, SCRAM and others it implements itself ([WildFly benchmark](wildfly-benchmark.md#3-elytrons-own-algorithms)) |
| A5 | `AlgorithmParameters`, trust and key managers, the default `SSLContext`, Kerberos, SASL mechanisms | [counted on WildFly](wildfly-benchmark.md#1-apis-without-specs) |
| A6 | XML signatures through the JDK: `XMLSignatureFactory.newSignatureMethod`, `newDigestMethod` | SAML documents Keycloak signs and verifies, in `XMLSignatureUtil`; the reference expects 2 more assets for verifying, and the signed documents' digests once this is done ([quality plan](quality-plan.md#keycloak-recorded-2026-12-28)) |
| A8 | TLS by opening an `https` URL | at most 57 reached calls on Keycloak, 105 on WildFly, 54 on Jenkins; reported only where the URL is known to be `https`, which isn't counted yet. The reference has one, Liquibase's connection for its analytics' configuration |
| A9 | `UUID.randomUUID` as a random generator | 42 reached calls on Keycloak, 42 on WildFly, 6 on Jenkins; whether to report it is open, as most are plain identifiers |
| A10 | SSH clients: Apache MINA SSHD's `SshClient` | 1 reached use, Jenkins' CLI with `-ssh` |

### Beyond the code

| # | What | Known so far |
| --- | --- | --- |
| P15 | Values from configuration | Keycloak's default signature algorithm, `https-protocols`, `fips-mode`; most of WildFly's choices in `standalone.xml`. What an option means is data per product, its default is read from the bytecode |
| R1 | Classes the JCA creates for `getInstance` from a provider's registrations aren't reached | Mostly Bouncy Castle's. Services methods ask a provider for directly are, since 2026-12-30. Tried on 2026-12-30 with every provider registering a name the JDK's don't: 392 more occurrences on Keycloak and 531 on WildFly, nearly all Bouncy Castle's own, and 774 of the 992 application methods on a running Keycloak's recorded stacks instead of 720. Which provider serves a name comes first (R4), or too much is reached. Also left: Bouncy Castle's `$Mappings` classes, 114 of the 218 methods still missed then, whose names are put together at run time; and services whose type the method asking doesn't say, e.g. Elytron's SASL and HTTP mechanism factories |
| R2 | What Jenkins' Jelly views call isn't an entry point | with XStream's converters and winstone, loaded by name, 8 of the 81 reached places [reviewed](quality-plan.md#jenkins-reviewed-2026-12-29). `@Extension` as a bean annotation reaches none of them, nor any other use |
| R3 | Command-line tools a distribution ships | Keycloak's `kcadm` and `kcreg`, supplied by hand with `--entry-points` today |
| R4 | The provider order the reached code sets up | an insert's position, the JDK's aliases, `--jdk` and `--java-security` ([provider resolution](provider-resolution.md)) |
| R5 | Classes Quarkus creates that nothing in its generated code shows | `@ApplicationPath` classes as beans and picocli's `@Command`s as instantiated: 35 more recorded methods in a [trial](quality-plan.md#why-start-up-isnt-reached), 8 more reached occurrences |
| R6 | Calls marked reached that never run | 18 of 100 sampled in Keycloak's dependencies: mostly a branch on a value nobody passes, e.g. a provider or H2's `-tcpSSL`, then libraries not shipped ([quality plan](quality-plan.md#keycloaks-dependencies-a-sample-reviewed-2026-12-29)) |
| F1 | What isn't read of a distribution | an identity for bundled JARs without a single `pom.properties`, and for class directories; the CBOM's metadata saying what was read |

## What the CBOM says

| # | What | Why |
| --- | --- | --- |
| C1 (P7, D9) | Which use is which: dependencies of an occurrence, where an asset's are the union of them today | A cipher at two places with a key each depends on both keys at both. Options in [cyclonedx-occurrence-links.md](cyclonedx-occurrence-links.md); the JDK as a component providing what it serves goes with it |
| C2 (P8, D10) | Why a finding gave no asset | An API known, its object not: nothing says so today |
| C3 (D1) | What the limits for reading providers' registrations left out | A provider's registrations read from its code keep to 512 values and 64 tests of a condition (`ProviderRegistrations.MAX_VALUES`, `MethodCfg.MAX_TESTS`), which aren't settings and aren't reported. Nor does `ArtifactAnalysis` count reads of unknown origin |
| C4 | Security levels, classical and quantum | What a CBOM is mostly read for, and not written at all |
| C5 | Endpoints as services, with the cryptography each reaches | The reachability design's last part; after C1, or a service would claim an asset's every algorithm |
| C6 | A reproducible file: timestamp and serial number | `ReproducibilityIT` has to leave the timestamp out |
| C7 | Certificates and trust stores | Set aside, not ruled out: [certificates.md](certificates.md) |

## The shape of the code

From the [design modelling](design-modelling.md), where the decisions are.

| # | What | Why |
| --- | --- | --- |
| S1 | How values and objects are followed: about eight classes, among them `Heap`, `Callers`, `Flow`, `ObjectCalls` and `CryptoCallIndex` | D17, one idea, changed 12 source files. First [the design afresh](design-modelling.md#the-value-analysis-designed-afresh-d20-proposed-2026-12-29) (D20), then the way there |
| S2 (D4) | `Analyzer` in named parts, the interpreter behind an interface | 1,810 lines. Part of S1 |
| S3 (D3) | A name for `DemandCallIndex` that says what it does | It interprets all a scan needs, not only callers. With S1 |
| S4 (D5) | One identity for methods inside the engine | Measured first |
| S5 (D6, D7) | The screen as a `CryptoApiMatcher` predicate; existing classes moved to the packages decided | As steps touch them |
| S6 | Replacing sonar-cryptography | [Why, and what limits us](sonar-cryptography.md). `AlgorithmCatalog` is the one place it's asked. In order: the enricher, keeping OIDs and functions, then the model classes and mappers, then what's left of `java` and `engine`. Its modules aren't on Maven Central, so it comes before publishing |

## The product

| # | What | Depends on |
| --- | --- | --- |
| T1 | A library apart from the command line | |
| T2 | A Quarkus extension | T1, S6 |
| T3 | Container images: the files, the image's JDK and its `java.security` | R4 |
| T4 | Caches: a JAR's own result kept whatever the other artifacts, the graph's facts | A first run has to be fast without them |
| T5 | Memory: what bounds a run, and how many JARs are open | Keycloak completes in 2 GB, WildFly in 3 GB |
| T6 | Whether given methods are reached, to assess what a CVE means for a program: [in stages](#t6-whether-given-methods-are-reached) | By stage |

### T6: whether given methods are reached

Proposed 2026-12-30. Given the methods a vulnerability is exploited through, tell whether the program's entry points reach them, and by which path. The methods are input: finding them for a CVE isn't cryptid's.

The answers:

- **not present**: no JAR has the class or method;
- **can't run**: a class it needs is missing;
- **reached**: with a path. It doesn't say the vulnerability can be exploited, and the entry points don't tell how exposed it is yet ([trial](method-reachability.md#findings));
- **unknown**: no path was found, with where the trail ends going back through the callers. Never "not affected": a wrong one hides a vulnerability, and paths are missed, e.g. through reflection.

| Stage | What | When |
| --- | --- | --- |
| 1 | A trial in a scratch copy, on CVEs of libraries Keycloak and WildFly ship | Done 2026-12-30: [examples and findings](method-reachability.md). Not every answer was checked by hand |
| 2 | The query: `ProgramReach` answering by method, the trail back through `CallGraph`'s callers, a command and an output of its own | Between steps of S1. The trail has to follow calls through supertypes, and say who creates the class |
| 3 | Hints where the trail ends: the class's name in strings and service files | With 2 or after it; matches names only, follows no values |
| 4 | Reflective calls followed by the walk, where the class's name is known | After steps 5 and 6 of [the way there](design-modelling.md#the-way-there-decided-2026-12-29), as it needs values followed. Changes the CBOMs |
| 5 | Saying "not affected", as VEX | After R1, R2, R5 and stage 4, and only if few of the methods recorded running are missed |

To keep it in step with the rest: S1 goes first, and this asks nothing of the value analysis; `CallGraph` and `ReachabilityWalk` know neither cryptography nor CVEs; there's one walk for both uses, so a path fixed for one is fixed for the other. Calls into the JDK aren't in the graph, so the JDK's own methods can't be asked about.

## Open questions

- Reachability: only instantiated classes are dispatched to, overrides of JDK methods and method handles are taken as reached, entry points are searched for in top-level artifacts only. The quality plan checks what these give.
- Reachability: initializing a class also initializes its superclass, which isn't followed where only static members of the subclass are used; creating an object covers it, through the constructors. Measured 2026-12-30, following it reaches 8 more methods on Jenkins, 4 on Keycloak and 13 on WildFly, and no more uses of cryptography, so it's left until a program needs it.
- Endpoints (C5): a service per method or per class, the exposure of messaging, and which authentication annotations to read.
- Whether shaded code belongs to the component shading it or to the original library.
- The tests running sonar-cryptography's rules, once it's replaced: kept, or a frozen baseline.
- The Quarkus extension's name: `quarkus-cbom` or `quarkus-cryptid`.
