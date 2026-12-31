# Architecture

How cryptid turns a CycloneDX SBOM into a CBOM, which class runs each step, and which classes of other libraries it relies on. The class counts come from the shipped, tree-shaken runner JAR, so they show what is reachable, not what is declared. Measured on 2026-11-08 with sonar-cryptography 1.7.0 and Quarkus 3.40.1.

No SonarSource analyzer under the Sonar Source-Available License (SSALv1) is on the classpath; see [Licensing](../README.md#licensing).

## Input and output

**Input**: a CycloneDX SBOM, JSON or XML.

- Components with a `pkg:maven/…` purl of type `jar` (the default) or `test-jar` are analyzed; `pom` components are dropped, other types skipped.
- The `dependencies` graph says which artifacts' copies of a class an artifact prefers, for the few classes that are in several JARs with different contents.
- `metadata.component` becomes the CBOM's root.

**Output**: a CycloneDX 1.7 CBOM.

- `metadata.component` is a shallow copy of the SBOM root; `metadata.tools` names cryptid and sonar-cryptography.
- `components` holds a `library` copy of every SBOM component with crypto assets, and the `cryptographic-asset` components.
- `dependencies` links each library to the assets located in it, and assets to assets (e.g. an algorithm to its key), as sonar-cryptography's builders produce them.
- An occurrence's `location` is `g/a/v[/classifier]/package/Source.java`. Its `line` is set when the class has a line number table; there is no column offset. `additionalContext` is the matched API, e.g. `javax.crypto.Cipher#getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;`.

```json
{ "type": "cryptographic-asset", "name": "AES-128-GCM",
  "evidence": { "occurrences": [
    { "location": "com.microsoft.sqlserver/mssql-jdbc/13.4.0.jre11/com/microsoft/sqlserver/jdbc/SecureStringUtil.java",
      "line": 88, "additionalContext": "javax.crypto.Cipher#getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;" } ] },
  "cryptoProperties": { "assetType": "algorithm", "oid": "2.16.840.1.101.3.4.1",
    "algorithmProperties": { "primitive": "ae", "parameterSetIdentifier": "128", "mode": "gcm" } } }
```

Keycloak 26.8.2 (`src/test/resources/keycloak-26.8.2.zip.cdx.json`, derived from the release ZIP, see the README): 479 Maven components, 477 distinct JARs, giving 613 crypto assets with 3,721 occurrences in 66 components (2026-12-03). The assets are algorithms (hash, block cipher, MAC, signature, public-key encryption, KDF, AEAD, stream cipher, XOF, KEM, key agreement), related crypto material (secret, public and private keys, salts, IVs, nonces) and protocols (TLS).

## Packages

The code is in `io.github.aloubyansky.cryptid`, with dependencies going one way:

```text
cryptid             the API: Cryptid, AnalysisInput, InputArtifact, AnalysisOptions, EntryPoint,
                    and the result model (CryptoInventory, CryptoAsset, AssetOccurrence, ...)
cryptid.cli         CLI, SBOM reading, CBOM assembly (GenerateCbomCommand, SbomReader, CbomAssembler)
cryptid.analysis    AnalysisRun: phases A and B over all artifacts, the merge, the cache
                    (CacheKey, InventoryJson), BuildInfo
cryptid.cyclonedx   API too: CbomWriter, writing an inventory as a CycloneDX CBOM
cryptid.scan        BytecodeScanner: phases A and B for one JAR; AssetCollector: sonar-cryptography's
                    output to the result model; ArtifactScan, the result of one JAR
cryptid.model       StatedAssets: findings to assets; TranslatedAlgorithms: what an algorithm is, over sonar-cryptography
cryptid.detection   CryptoEventDetector, CryptoEvent, CryptoCallIndex, Finding, Loc,
                    ValueFactories, CryptoContexts, KnownClasses
cryptid.reach       ProgramReach: what of a program can run; Availability: code missing classes
                    stop; ReachabilityWalk; EntryPointDetector: entry points and instantiated classes, from the declarations
cryptid.spec        CryptoApiSpecs, CryptoApiMatcher: the specs and matching calls to them;
                    RegistryNames: a registry's names as one JAR sees them;
                    EntryPointSpecs: the entry-point and instantiation specs
cryptid.bytecode    Analyzer, AVal, CallSite: the analysis core; Heap, ObjectCalls:
                    objects, fields per object, maps by contract (map-contracts.yaml);
                    Flow: the values of arguments detection asks for; DemandCallIndex
                    puts together Rounds: interpreting what's asked for; Facts: what's known then;
                    Callers, CallerWalk, Evaluation, GivenValues: values passed in from callers
cryptid.jca         Providers: a program's security providers, the names they register services by
                    (ServiceNames) and which of their classes serve the reached uses (Served);
                    ProviderRegistrations, JdkProviders: their registrations, read from the
                    analyzed JARs and from a JDK's runtime image; JcaUse, ProviderInstall: what
                    detection records for ProviderResolution; ServiceRequests:
                    services methods ask a provider for and create; RegistryTables: the specs'
                    registries read from the analyzed JARs
cryptid.program     Program: the program as read, without interpreting it; JarCache: the class
                    files; JarIndex, Names: what a JAR's classes declare and their methods read,
                    store and call, recorded in that one read, as numbers; JarModels: the index as
                    whoever interprets in a JAR asks it, and the class files of the methods
                    interpreted; Hierarchy: the class table; Types: an artifact's view of it, and the
                    JDK; CallGraph, MethodFacts: the calls between all methods; CalledMethod:
                    the method a call names
cryptid.util        Parallel: tasks applied to inputs in parallel; nothing of cryptid

cli -> cryptid (API), cryptid.cyclonedx (API) -> analysis -> scan -> model -> detection -> spec -> bytecode -> program
cli -> cyclonedx
```

The root package holds the API; the other packages are internal. See [foundation.md](foundation.md#phase-1-api-decided-2026-11-26) for the result model and [its phase 2](foundation.md#phase-2-api-decided-2026-11-27) for the analysis API.

`bytecode` and `spec` use no sonar-cryptography types. `detection` and `model` use its value, context and node model, and its translators. The tests mirror the packages; the rule-based reference they compare with is in `cryptid.reference` (test sources only).

## Pipeline

```mermaid
flowchart TB
  sbom[/"SBOM (CycloneDX JSON or XML)"/]
  s1["1 Read SBOM, group by artifact<br/><code>GenerateCbomCommand</code>, <code>SbomReader</code>"]
  s2["2 Resolve binary JARs<br/><code>ArtifactResolver</code>"]
  s3["3 Phase A: read all JARs, without interpreting<br/><code>Hierarchy</code>, <code>CallGraph</code>"]
  subgraph perjar["for each JAR, in parallel (--threads)"]
    s4["4 Phase B: interpret the candidate methods' closure<br/><code>BytecodeScanner.prepare</code>, <code>Types</code>"]
    s5["5 Detect from the API specs<br/><code>CryptoEventDetector</code>, <code>CryptoCallIndex</code>, <code>CryptoApiMatcher</code>"]
    s6["6 Translate to crypto assets<br/><code>Translation</code>"]
    s7["7 Collect the artifact's inventory<br/><code>AssetCollector</code>"]
  end
  s8["8 Resolve reached JCA uses to providers' classes<br/><code>ProviderResolution</code>, <code>ProviderRegistrations</code>"]
  s9["9 Merge, write the CBOM<br/><code>CryptoInventory</code>, <code>CbomAssembler</code>"]
  cbom[/"cbom.json (CycloneDX 1.7)"/]
  sbom --> s1 --> s2 --> s3 --> s4 --> s5 --> s6 --> s7 --> s8 --> s9 --> cbom

  cdx[("cyclonedx-core-java<br/>packageurl-java")]
  mvn[("quarkus-maven-resolver")]
  cf[("jdk-classfile-backport")]
  rules[("crypto-api-specs.yaml<br/>com.ibm:engine")]
  mapper[("com.ibm:mapper<br/>com.ibm:java translators<br/>com.ibm:enricher")]
  out[("com.ibm:output")]
  s1 -.-> cdx
  s2 -.-> mvn
  s3 -.-> cf
  s5 -.-> rules
  s6 -.-> mapper
  s7 -.-> out
  s9 -.-> cdx

  classDef ours fill:#e3f0eb,stroke:#1f6f5c,color:#1d2421
  classDef ibm fill:#e7eaf7,stroke:#3b4fa0,color:#1d2421
  classDef lib fill:#f4ecd9,stroke:#8a6418,color:#1d2421
  class s1,s2,s3,s4,s5,s6,s7,s8,s9 ours
  class rules,mapper,out ibm
  class cdx,mvn,cf lib
```

Green: this project. Blue: sonar-cryptography modules (Apache-2.0). Beige: other libraries. Dashed: uses.

| Step | What it does | Data passed on |
| --- | --- | --- |
| 1. Read SBOM | Parses the SBOM, turns each Maven purl into a `MavenComponent` (groupId, artifactId, classifier, type, version, SBOM component), de-duplicates by bom-ref, and groups components with equal coordinates. | components grouped by artifact |
| 2. Resolve JARs | Resolves each artifact's binary JAR from the local repository or the configured remotes; artifacts that can't be resolved are logged and skipped. No sources JARs are needed. Each resolved artifact becomes an `InputArtifact` with its direct dependencies from the SBOM's graph, looking through components that aren't analyzed, such as POMs; the CLI then calls `Cryptid.analyze`, which runs steps 3 to 8 in `AnalysisRun`. | `InputArtifact`s |
| 3. Phase A | Reads every JAR's class headers and instructions, without interpreting them, into the class table (`Hierarchy`: every class with its superclass, interfaces and declared methods; of a class in several JARs with different contents, all copies) and the call graph (`CallGraph`: a type for each copy of a class, and for every method of every copy, the methods it calls and its lambdas and method references refer to, the classes it instantiates, those whose static initializers it runs by reading or writing their static fields, and its callers from real calls; calls resolve to the declaring class and to the copy of it the calling artifact sees, as spec matching does, so a shaded copy calls its own copies; calls into classes outside the SBOM, such as the JDK's, aren't kept; `dispatch` works on type ids). It also reads, per artifact, the annotations the entry-point specs name (on classes, methods and parameters, with their constant values), `META-INF/services` and the manifest's `Main-Class`: for the application's artifacts every class and method with its flags, for the others only those with such annotations. `EntryPointDetector` then finds the entry points in the application's artifacts with `src/main/resources/entry-point-specs.yaml`: roots, which the runtime starts by itself, and callbacks, which the framework calls on objects that exist, such as JAX-RS sub-resource methods and Stapler's web methods, entry points once their class, or a subclass inheriting them, is instantiated; and the classes instantiated without a visible `new`: beans, service providers, the classes declaring root entry points. Never skipped, also when every artifact's result is cached: what is reached and what can't run aren't kept with the results. Keycloak: 83,299 classes, 4,393 of them in several artifacts and 6 with copies that differ; 786,908 methods, 1,221,942 calls (27,138 through method handles), 114,941 instantiations, in about 5 s; 35 root entry points in the 38 `org.keycloak` artifacts (19 HTTP methods, 14 JAX-RS locators, `main` and its `run`), 722 callbacks in 145 classes, and 1,941 instantiated classes. `ReachabilityWalk` then walks the call graph from the roots, adding instantiated classes and their callbacks as it goes, and the services methods ask a provider for and create (`Providers.creations`, which interprets the few methods asking, `ServiceRequests`, and looks up what's registered), and propagates the set of entry points reaching each method; the inventory's occurrences get their reachability from it when it's built. Keycloak: 151,656 methods reached from 745 entry points, in about 1 s. | class table; `CallGraph`; a `DemandCallIndex` over them; reachability |
| 4. Phase B | Per JAR, in parallel: finds the candidate methods, those calling a specified API, from the instructions (`Analyzer.methodsCalling`, matched with `Types` over the JAR's view of the class table: of a class whose copies differ, the JAR's own, else its nearest dependency's, else the first artifact's; then the JDK), and interprets them with the methods their values depend on (`Analyzer.closure`: the writers of the fields they read and the exact methods they call, transitively), which gives them the values interpreting the whole JAR would. A call to a method of another analyzed JAR that only one method can run (static, private or final, or of a final class, as the class table records it in `ClassInfo.exact`) returns that method's summary there (`ExternalReturns`): read as made so far, nothing yet if it isn't, and asked for from the JAR having it, which interprets it there and publishes its summary each time it changes, the methods that read it interpreted again. The JAR's one analyzer does this, the same that answers questions about callers and summaries for other JARs: the candidates are one more question asked of it (`CallResolver.closure`), answered once a round has interpreted them and all they depend on. Scans take turns with such rounds: each goes on as far as what's interpreted allows, keeping the answers it has, and what all of them lack is interpreted together, until every scan is done. Methods whose summaries depend on each other across JARs reach their fixpoint together. Candidates are kept if their interpretation confirms them. Keycloak: 2,526 candidates, 8,078 methods interpreted of 777,498. | per method: call sites with receiver, arguments and created object |
| 5. Detection | `CryptoDetector` matches the kept methods' calls against the crypto API specs (`CryptoApiMatcher`), builds a `CryptoCallIndex` of them, and makes a `Finding` of every call to an API that reports on its own: the object the call creates with the objects linked to it, each a `CryptoObject` with its `CryptoEvent`s, one per call. Values an object may have are alternatives in its events; values from callers give a finding each (`FindingBuilder`). | findings: crypto objects and their links |
| 6. Stating assets | `StatedAssets` says which assets a finding's objects are, where, and what each depends on. It asks an `AlgorithmCatalog` what an algorithm is, in our own terms; `TranslatedAlgorithms` answers with sonar-cryptography's knowledge: `CryptoAssetModeler` runs its context translators, e.g. `JcaCipherMapper` for `"AES/GCM/NoPadding"`, the 19 Java reorganizer rules and the enricher, for one algorithm at a time, and `AlgorithmNodes` reads the result out of its nodes. Keys, other material and protocols are ours. | assets with their places and dependencies |
| 7. Artifact inventory | `AssetCollector` collects the stated assets into the result model: `CryptoAsset`s identified by name and properties, with an occurrence for each place (`CodeLocation`: artifact, source file, enclosing method, line, called method). The JAR's `ArtifactScan` is written atomically to `<cache directory>/<key>/<g>/<a>/<v>[/<classifier>].json` (`InventoryJson`), which later analyses reuse unless `rescan` is set; the CLI's `--work-dir` is the cache directory. The key (`CacheKey`) is a digest of everything a per-artifact result depends on beyond its JAR: cryptid's version, build time and specs, the classpath scope, and the coordinates, path, size, modification time and dependencies of every artifact, since callers in other JARs pass values in and other JARs resolve supertypes. A run with any of them changed analyzes everything again, in a directory of its own; nothing is deleted. | per-artifact scans |
| 8. Provider resolution | `Providers.resolve`, called by `AnalysisRun` once every JAR is scanned: the JCA uses detection recorded (`JcaUse`: a `getInstance` call's service type, the names and providers it may be given) that are reached are looked up, as the JCA looks them up, in the registrations of the providers whose classes the scans ask about, read from their JARs (`ProviderRegistrations`). An occurrence that only a JDK callback on a registered class reads, e.g. a key generator's algorithm name read in `engineGenerateKey`, is kept if its class serves a reached use; without entry points, all are kept. See [provider-resolution.md](provider-resolution.md). | the classes serving reached uses |
| 9. Assembly | `InventoryMerge` merges the per-artifact scans in artifact order into one `CryptoInventory`, with an `ArtifactAnalysis` per artifact (analyzed, cached or failed): one asset per content, with all its occurrences and the union of its dependencies. `CbomAssembler` writes it with `CryptoAssetComponents`: bom-refs derived from content, the same in every run; occurrences with `location` and `line`, the enclosing method as `symbol` and the called method as `additionalContext`. Each asset is linked from the components sharing an artifact its occurrences are in, so a value resolved at a caller is linked to the caller's component: `dependsOn` where the occurrence is a use, `provides` where it is a provision (`AssetOccurrence.role()`: the occurrence's class implements a type of `crypto-implementation-specs.yaml`, a JCA SPI or a Bouncy Castle primitive or provider type, or the occurrence calls a specified crypto API of its own artifact). Adds library components, links and metadata, and writes the CBOM atomically. | the CBOM |

### Bytecode interpretation

`Analyzer` interprets each method over abstract values (`AVal`), which hold four kinds of fact:

- what the value is: up to 32 possible constants, and its completeness: `EXACT` when the constants and sources are all it may be, `OPEN` when it may also be something else (a runtime value, `null`, an object, or what a limit left out), `TOO_MANY` past 32 constants, when none is kept;
- where it comes from: a bitmask of the enclosing method's parameters it may be passed through from unchanged, and the parameters of other methods it may be passed through from by way of a field (`StoredParam`: the storing method, the parameter index, and the objects the field was read on, the `this` of another method (`ThisOf`), known by class, or explicitly any object; at most 16), e.g. a constructor's parameter kept in a field;
- which objects it refers to (`Ref`): created at a site (`Alloc` for a `new`, `Result` for a call returning one), or the enclosing method's receiver; the analysis's own ids, meaning nothing in another;
- which of the enclosing method's parameters choose it, other than by being it (`selectors`, a bitmask): constants that differ between the sides of a branch on a parameter, merged where the sides meet, at the branch's immediate post-dominator (`PostDominators`, computed only once different constants meet; paths that throw and exception edges don't count, so a check such as `if (alg == null) throw ...`, or one deciding only whether code runs, selects nothing); what an exact method returns as selected by the argument passed for its parameter, e.g. `{SHA256withRSA, SHA384withRSA}` chosen by the JWS name a `switch` maps; an element at an index computed from a parameter. For a value without constants, e.g. a condition, the parameters it's computed from. Values stored into fields or arrays don't keep them.

Sets are kept sorted (`OrderedSet`), so results don't depend on the JVM run, and two of them merge in one pass. Every limit marks the value instead of dropping silently. Only the first two kinds and the selectors leave an analysis: `AVal.passed()` gives them as a `Passed`, without objects and with stored parameters as read on the receiver or on any object, which is what call sites in other JARs (`Callers.Arg`) are made of. Whether a stack entry takes two slots is the interpreter's, kept with the stack, not with the value. Detection's object graph knows objects by the id of the site creating them (`AVal.createdSites()`).

Values merge at control-flow joins; static and instance fields reach a fixpoint per JAR, or per closure of methods within a JAR, with the same values. Values only grow on the way there, and methods are interpreted from one queue (`Worklist`): each method's interpretation records what it read, its readers are queued again when one of those changes, and methods are first queued in the order of what their values depend on (`DependencyOrder`), those depending on each other together, so that most are interpreted once. A method read before it's interpreted, e.g. one a call resolves to by the receiver's class or by inheritance, which a closure doesn't have, or a field's writer, is queued first, with what it depends on not interpreted yet, and the read gives no value yet (`AVal.PENDING`, told apart from a summary that is no value by identity), as does what's computed from it: its reader is interpreted again once the method is, and keeps no trace of having read it early, so the answer doesn't depend on the closure first asked about. A method is interpreted at most 20 times in one analysis; one reaching that leaves the analysis not converged, and is queued again by the next. Across JARs, `DemandCallIndex` keeps one analyzer per JAR, driven by `Workers`: each JAR has an inbox, and one thread at a time handles its messages and interprets its queue, holding its analyzer's monitor and no other, so no thread waits for another holding a lock. A read of another JAR's method's summary gives what's published so far, nothing yet if it isn't made, and asks that JAR for it; the JAR publishes it each time the method is interpreted and it changed, and posts its readers a message queuing them again. Asking and interpreting take turns. A question (`CallResolver.ask`), e.g. what a call gives, is answered from what is interpreted; a method it needs that isn't, e.g. a caller, is noted, and it stays open. `DemandCallIndex.round` then interprets all methods noted, with what they depend on, within and across JARs, until no JAR has a message or a queued method left, and the open questions are asked again. While questions are asked nothing is interpreted, so what they read is final and doesn't depend on what other threads ask; what was found while something was missing is kept until the next round at most. See [value-worklist.md](value-worklist.md). A field's value is the union of what is stored into it, but a read on objects of known allocation sites keeps which objects it was read on (`Heap`, see [heap-abstraction.md](heap-abstraction.md)): its stored parameters are tagged with those objects, and resolve through the calls that created and set them up (`ObjectCalls`), located there, instead of through every caller of the storing method. Objects are followed through exact methods' returns, through getters on `this`, and through maps by contract (`map-contracts.yaml`), with keys passed as parameters resolved where they're passed. A read on objects only opaque calls return gives nothing, and is counted per run. A call's result keeps what its arguments depend on where the callee's summary may be more than its constants and parameters, as an opaque call's result does, so that a value computed from a parameter in a callee, in this JAR or another, stays selected by it. Detection asks for argument values through `Flow`: the constants chosen in the method, those passed in by callers, each with the call choosing it, and where the answer may be incomplete, each gap located (`Flow.Gap`: why, the method, and the site the value is reported at there: the call itself, a caller passing an open or unknown value, the site passing it into a method nothing analyzed calls). Constants a caller's choice selects are evaluated on what it passes: the walk records every way down from the method it calls to the API call (`CallerWalk.Way`, through a field a constructor stored from its parameters too), and `Evaluation` re-interprets each method on the way with what it's given (`MethodInput`, `Analyzer.callsGiven`), conditions on constants deciding the side taken, without changing what the analysis found (`Heap.frozen`, no field stores); see the README's limitations for what it evaluates. Callers are walked up by one `Callers.Walk`, each method and set of parameters once, through supertypes too, a `Step` reading each argument passed for a parameter followed and saying which of the caller's parameters to follow further. A field read on `this` at the API's call resolves through the objects the method's callers call it on, in any JAR, each caller's artifact answering with its own analysis (`CallResolver.resolveOnReceiver`); a method nothing analyzed calls gives nothing, except a callback only the JDK calls, which keeps every caller of the storing method and leaves the choice to provider resolution. What a call runs is decided in one place, `Callee`: a method the class named inherits is followed to the class declaring it, in any JAR, where no override can run instead (static, final, `super.m()`); else calls dispatch by the class a receiver's objects are, a factory's objects keep the call that returned them, one level, and a method returning its receiver, as a builder's setters do, makes its call's result the receiver's objects. A read on objects only opaque calls return gives nothing, and the run logs how many there were ("Field reads on objects of unknown origin").

Two kinds of tables are read from the analyzed code, never run. A spec's registry (`registries` in `crypto-api-specs.yaml`) names a map a library fills, and the fields of the objects it stores: `RegistryTables` reads it from the copy of its class each scanned JAR sees, e.g. xmlsec's `JCEMapper` for the W3C XML Encryption URIs, and the detector translates names through it. A provider's JCA registrations (`ProviderRegistrations`) are its `Provider.put` and `new Provider.Service(...)` calls, evaluated through their methods' callers one at a time; `JdkProviders` reads a JDK's own from its runtime image, which classes are providers coming from the modules' descriptors and `java.base`'s subclasses of `Provider`. A registration in an `if` on `String.equals` counts for the callers whose values pass the test (`Analyzer.recordGuards`). Before phase B, the registrations of the JDK's providers and of the artifacts with a `Provider` subclass give the names of JCA services (`ServiceNames`): a spec value with `registered` takes, for a name the translators don't read, another name of its service they do, e.g. `SHA256WITHRSASSA-PSS` for Bouncy Castle's `SHA256withRSAandMGF1`. See [heap-abstraction.md](heap-abstraction.md) and [provider-resolution.md](provider-resolution.md). String constants fold through concatenation (`makeConcatWithConstants`), `toUpperCase`, `toLowerCase`, `trim`, `valueOf` and similar, and arrays are objects of their allocation sites whose elements are one field, any index: what the creating method stores into them, exact where the creating method reads them before they leave it, or other methods read them through private fields none of whose readers lets them leave or writes them; an array passed to a call counts as its elements' value there, e.g. protocol names given to `SSLParameters.setProtocols`. A library's static constants resolve by field name. A method reference (`SHA256Digest::new`) is recorded as a call site of the referenced method with unknown receiver and arguments, so APIs that report by their type are detected; a lambda's body is a method of its own, with its own call sites.

### Detection

`RuleTable` indexes the root rules by method name and owner type. For each call site, the detector looks up the rules for the call's name and its owner or, for rules that don't match exact types only, the owner's supertypes; the rule's `MethodMatcher.matchKeys` then decides, including parameter types. On a match it builds a store tree as sonar-cryptography's engine does from source:

- the rule's action factory sets the store's action, e.g. the algorithm name implied by the constructor;
- each constant of a detectable argument goes through the parameter's value factory into the store, or into a child store when the parameter has `shouldBeMovedUnder`;
- depending rules are matched against the calls that created or received the argument object;
- next rules are matched against calls on the object the matched call created, e.g. `init` on the `Cipher` from `getInstance`;
- a detectable argument with several possible constants yields one finding per value, up to 16 combinations per match;
- a detectable argument passed in through the enclosing method's parameters is resolved from its callers (`DemandCallIndex`: callers found through the call graph, each interpreted as a closure in every artifact containing its class, once per run), as far up the callers as the value is passed on, each method and parameter set once, through superclasses and interfaces (a call to `T.m` reaches implementations of `m` in subtypes of `T`). Each value becomes a separate finding located at the caller, where the value is chosen.

Crypto objects are followed across the methods of a JAR (`CryptoCallIndex`, through arguments and return values, as far as they go; a call site already on the chain, `CallChain`, isn't entered again); constant values across methods and JARs. Since 2026-12-06 the graph reads methods by `int` id from a `MethodSource`, today one JAR's interpreted methods (`MethodSource.of`, calls matched by exact signature), and walks each method's `MethodSummary` (its calls to specified APIs, objects, calls on parameters, results returning their receiver or a callee's object), made once, the JAR's own up front. Since 2026-12-06 an object a JAR's method returns is also followed to its callers in other JARs (`JarMethods`): the calls that may run the method, through supertypes too, come from `CallResolver.callsReaching` with their callers interpreted on demand, as for values, and the caller's calls are matched with its own JAR's class table and located in its artifact, e.g. Keycloak's crypto provider creating an AES-GCM cipher in `keycloak-crypto-default` that `keycloak-core` initializes. Calls in another JAR's method aren't followed into its callees yet.

## What specs hold, and what is read from the code

Decided 2026-11-28. Specs are maintained by hand, and hold only what code can't tell:

- the contracts of the JCA and of the crypto APIs applications call outside it: which argument carries the algorithm, in what unit, what links to what;
- the contracts of frameworks: entry points, and the types cryptography is implemented through (`crypto-implementation-specs.yaml`). An occurrence in a class implementing cryptography is a *provision*, any other a *use*;
- meanings no code states, such as security levels.

Everything else is read from the analyzed JARs, never run: values where they're chosen, how objects are composed, the names a provider registers, and what is reached. A provider's catalog isn't reported as such: its provisions are reported where a reached use resolves to them.

## What the runner JAR contains

The build produces `target/cryptid.jar`, an uber-jar tree-shaken with `quarkus.package.jar.tree-shake.mode=classes`: 10,581 classes, 19.6 MB (15,871 classes and 27.4 MB without tree-shaking, with the same CBOM output). Each class was mapped to the dependency it comes from:

| Group | Classes kept | Largest contributors (kept / in the dependency) |
| --- | ---: | --- |
| Maven resolution | 3,991 of 5,822 | guava 1,043/1,970, guice 449/460, maven-core 316/444, httpclient 296/470, sisu.inject 230/261, maven-resolver-impl 180/183, httpcore 166/253, sisu.plexus 150/167, maven-resolver-api 143/146, maven-model-builder 120/130 |
| CycloneDX I/O | 3,127 of 4,374 | jackson-databind 766/813, woodstox 706/942, cyclonedx-core-java 289/303, json-schema-validator 281/314, commons-collections4 215/615, jackson-core 210/221, commons-io 187/429, snakeyaml 138/237, stax2-api 109/125, jackson-dataformat-xml 62/64, `com.ibm:output` 11/17 |
| Crypto analysis | 1,757 of 2,259 | jdk-classfile-backport 659/676, `com.ibm:mapper` 356/399, gson 217/222 (the mapper's cipher-suite table), `com.ibm:java` 155/168, commons-lang3 150/422, `com.ibm:engine` 142/201, this project 40, `com.ibm:enricher` 21/21, sonar-analyzer-commons 12/97, `com.ibm:common` 5/6 |
| Quarkus runtime | 1,706 of 3,368 | smallrye-config 249, picocli 228, jboss-logmanager 191, quarkus-core 176, arc 171, generated 97, cdi-api 110, jboss-threads 64 |
| Not shipped | 0 | `com.ibm:rules` (a transitive dependency nothing uses); `sonar-plugin-api` (provided scope) |

The sonar-cryptography classes that remain:

- **engine** (142): the rule model (`rule`, `rule.builder`), values and contexts (`model`, `model.context`, `model.factory`), `detection`, and `callstack` and `hooks`, which are reachable only because `DetectionStore` implements the hook observer.
- **java** (155): the rules under `rules.detection` (Bouncy Castle 314 roots, JCA 31, SSL 6), the context translators and `JavaReorganizerRules`.
- **mapper** (356): the `INode` model (algorithms, modes, paddings, functionality, curves), the string mappers for Bouncy Castle, JCA and SSL, and the reorganizer. The Go and pyca mappers are removed.
- **enricher** (21), **output** (11: `CBOMOutputFile` and its builders, no longer used since 2026-12-05, still a transitive dependency), **common** (5).

## Integration with sonar-cryptography

The tool uses sonar-cryptography's knowledge, not its engine. These are the classes that use its types, from the constant pools and signatures of the compiled classes:

| Class | sonar-cryptography types used | Why |
| --- | --- | --- |
| `ValueFactories` | `IValueFactory`, `IActionFactory`, `ResolvedValue`, `IValue`, `IAction`, the factory classes, `Mode` | turn a call's constants into sonar-cryptography's values, exactly as its rules did; factories are created from the specs, with explicit class lists for tree-shaking |
| `CryptoContexts` | `IDetectionContext` and its context classes, `IBundle` | the context and library translation takes, created from the specs |
| `CryptoAssetModeler`, `TranslatedAlgorithms`, `OwnModels` | `IContextTranslation`, `INode`, `NodeOrigin`, `AbstractAssetCollection`, `DetectionLocation`, `Reorganizer`, `IReorganizerRule`, `Enricher` | the context translators (loaded reflectively: their signatures mention sonar-java types; class names are compile-time constants, which tree-shaking follows), an algorithm's node with its parts, reorganizer and enricher |
| `AlgorithmNodes` | `INode` and the model's node classes | reads an algorithm's name, properties and parts out of its nodes, as sonar-cryptography's output did |
| `Loc`, and the marker `org.sonar.plugins.java.api.tree.Tree` | sonar-java's `Tree`, as an empty interface of our own | only for the tests that run sonar-cryptography's rules as a reference: two lambdas in the `JcaGCMParameterSpec` rules cast to `Tree` |
| `Analyzer`, `AVal`, `Heap`, `HeapView`, `ObjectCalls`, `Flow`, `CallSite`, `DemandCallIndex`, `Callers`, `JarCache`, `Types`, `CryptoApiMatcher`, `CryptoCallIndex`, `CryptoDetector`, `Finding`, `StatedAssets`, `AssetCollector` | none | the analysis core, spec matching, findings and assets |

In the tests only: sonar-cryptography's rules (`SonarCryptographyRules`, `RuleTable`, `RuleTypes`) and `RuleSpecExporter`, read to check the specs against the rules they were exported from (`RuleSpecDriftTest`). sonar-analyzer-commons is a test dependency. The rule-based detection that the spec-based pipeline was compared with (`RuleDetector`, `RuleAssetModeler`) was retired on 2026-12-13. Since 2026-12-28 `AssetBaselineTest` keeps a baseline of the assets stated.

## The detection rules

Walking `JavaDetectionRules.rules()` at runtime:

| Measure | Value |
| --- | --- |
| root rules | 351: Bouncy Castle 314, JCA 31, SSL 6 |
| distinct rules reachable | 2,563 (1,257 `DetectionRule`, 1,306 `MethodDetectionRule`), at most 4 levels deep |
| distinct matcher keys (owner types, names, parameter types) | 515 |
| distinct method names | 18; `<init>` in 2,411 rules, then `newInstance` 63, `init` 37, `getInstance` 33 |
| edges | 18,862 to depending-parameter rules, 1,167 to next rules |
| parameters | 1,207; 319 detectable, 187 of them moved under a child store |
| value factories | block size 139, algorithm 36, key size 31, algorithm parameter 27, MAC size 20, digest size 18, boolean 12, salt size 10, operation mode 9, others |
| action factories | 2,361 `ValueActionFactory` (the asset name comes from the rule), 8 others |
| exact-type rules | 1,337 match the owner type only, never subtypes |
| contexts | 11 used, all with Java translators |

Most information comes from which API is called, mostly Bouncy Castle constructors, rather than from argument values.
