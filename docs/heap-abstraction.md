# Heap abstraction: our own engine or a framework

Research started 2026-11-29. Objects named by allocation site, fields per object and collections by contract are the direction; this record decides what builds them. What's still open is in the [roadmap](roadmap.md).

## Candidates, from their repositories (2026-11-29)

| | License | Language | Latest release | Points-to | Demand-driven | Class files read |
| --- | --- | --- | --- | --- | --- | --- |
| [SootUp](https://github.com/soot-oss/SootUp) | LGPL-2.1 | Java | v3.0.1, 2026-08-07 | `sootup.spark`, `sootup.qilin` (context-sensitive) | not found | ASM |
| [Tai-e](https://github.com/pascal-lab/Tai-e) | LGPL-3.0 | Java | v0.5.4, 2026-06-22 | whole program, heap abstractions and context sensitivity, plugins | no | Soot 4.4.1 (a modified JAR) and ASM |
| [WALA](https://github.com/wala/WALA) | EPL-2.0 | Java | v1.9.0, 2026-10-30 | 0-CFA to k-CFA, and `com.ibm.wala.demandpa` | yes, `DemandRefinementPointsTo` | Shrike, up to version 71 (JDK 27) |
| [OPAL](https://github.com/opalj/opal) | BSD-2-Clause | Scala | 7.0.0, 2025-12-16 | configurable points-to modules | not found | its own reader (`br`, `da`) |
| [Doop](https://github.com/plast-lab/doop) | UPL, with Scaler and Zipper under their own | Java and Datalog | no releases, active | whole program, the most context variants | no | Soot or WALA front end, facts for Soufflé |

What the table says before any prototype:
- **Licenses.** cryptid is Apache-2.0. BSD-2 (OPAL), EPL-2.0 (WALA) and UPL (Doop) sit beside it without questions. LGPL (SootUp, Tai-e) is usable as a dependency, but weak copyleft is a question for the Quarkus extension (step 6) and for anyone embedding the library.
- **Doop** needs Soufflé, a native Datalog engine, and runs whole programs through a Soot or WALA front end. A native toolchain doesn't fit a library and a Quarkus extension. It stays as a reference for precision, not as an engine.
- **Tai-e** reads classes through an old, modified Soot. Which class file versions it takes is to be checked first; Keycloak 26.8.2 is compiled for Java 17.
- **WALA** is the only one with demand-driven points-to (Sridharan and Bodík's refinement), the shape the roadmap asks for: questions from the detections backward.
- **OPAL** is an abstract interpreter with value domains at its core, which is what `Analyzer` is. It brings a Scala runtime.

## Plan

Scale first, since it decides the most for the least work: each candidate builds a call graph and points-to over Keycloak 26.8.2's JARs, time-boxed, in a 2 GB heap, timed. A candidate that can't is set aside with the measurement. The ones left answer the boundary's questions on the precision cases (the roadmap's list), as fixtures and on xmlsec's `JCEMapper`. Our own engine is measured on the same fixtures, with a prototype of option A step 1 on a branch.

Prototypes live outside the main build, so that no framework becomes a dependency before the choice.

## WALA 1.9.0 (2026-11-29)

Keycloak 26.8.2's 549 JARs from the SBOM, all in WALA's application loader, the running JDK 21 as primordial, and cryptid's 745 entry points as `DefaultEntrypoint`s, all resolved. No reflection, no exclusions, no tuning. Prototype in the scratchpad, not in the repository.

| Stage | Time | Heap | Result |
| --- | --- | --- | --- |
| Class hierarchy | 9 s | 1.3 GB live | 111,638 classes (84,115 application), 973,446 methods |
| CHA call graph | about 12 min | thrashes in 2 GB; in 10 GB fails | `CHACallGraph.init` throws on a JDK lambda (`LambdaMetafactory` synthetic) |
| RTA call graph | 116 s | fits in 2 GB | 76,662 methods |
| 0-CFA call graph | 222 s | fits in 2 GB | 62,918 methods |
| 0-1-container CFA, constant-specific keys | not done in 15 min | 10 GB | partial |
| Demand-driven refinement points-to, on the RTA call graph | 3 queries in 2 to 26 ms, the 4th not done in 8 min | near 10 GB | precise where answered |

cryptid on the same input: 151,656 of 786,908 methods reached in about 1 s, the whole run 13 s in 2 GB.

Findings:
- **The base call graph alone costs 8 to 17 times cryptid's whole run.** Demand-driven points-to in WALA needs a call graph built first; it refines over one, it doesn't avoid one.
- **Reached methods aren't comparable yet.** WALA reaches half of what cryptid does, because it knows nothing of what the runtime instantiates and calls: CDI beans, service providers, callbacks. `DefaultEntrypoint` allocates the declared parameter types only. Using WALA would mean feeding it cryptid's entry-point and instantiation model as synthetic entry points.
- **Precision, where answers come, is what we want.** `RSAProvider.getSignature`'s `Signature.getInstance` gets 6 constants on demand. The partial whole-program run shows the opposite risk: 9,288 string constants at `HashUtils.hash`'s `MessageDigest.getInstance`: strings merged somewhere, likely through the JDK's collections or builders; not traced.
- **A demand query has no useful bound.** One query took 26 ms, the next didn't end in 8 minutes; the refinement budget is per pass in nodes traversed, not in time, and an earlier run spent 28 minutes without answering one query in a nearly full 10 GB heap.
- **Untuned.** Excluding JDK packages, budgets per query and models for `String` and collections would change the numbers. They are the same kind of work as building our own: models of contracts, and bounds.

Verdict: set aside as the engine. It fails the scale criterion by an order of magnitude before any precision work, and its unit of work, a whole-program call graph, is the one the roadmap rules out. It may still serve as an oracle for precision on fixtures.

## The other candidates, not measured (2026-11-29)

What set WALA aside is the shape of its work, not WALA: a whole-program call graph and points-to computed first, questions answered after. The other candidates share it:
- **SootUp** (Spark, Qilin), **Tai-e** and **Doop** compute whole-program call graphs and points-to.
- **OPAL** interprets each method abstractly with value domains, which `Analyzer` already does; its call graph and points-to are a whole-program fixpoint as well.

Each would also need what WALA needed from us: cryptid's model of what the runtime instantiates and calls, models of collections and strings, and bounds per question. That is most of the work of our own engine, with someone else's internals beneath it. Their scale on Keycloak isn't measured; the expectation from WALA's numbers is that none comes near 13 s, and measuring them would mostly confirm it.

What would reopen the question: a framework answering questions on demand without a whole-program call graph first. None of the five does.

## Conclusion so far

- The heap abstraction is built in our own engine, `Analyzer` and `CryptoObjectGraph`, behind the boundary the roadmap describes.
- The next measurement is our own: option A step 1, field values per allocation site, as a prototype on a branch, measured on Keycloak for time and heap, with the `JCEMapper` and secret-key differences reviewed one by one.
- WALA stays available as an oracle for precision on small fixtures, where its demand-driven answers can check ours.

## What to borrow (2026-11-29)

The frameworks agree on a data model and on algorithms that fit cryptid; what doesn't fit is when they do their work.

Data model:
1. **Two kinds of keys.** A *pointer key* is where a value lives: a local, a field of an abstract object, a static field, a return value, an array's contents. An *instance key* is the abstract object: an allocation site, with a context if any. A pointer key holds a set of instance keys (WALA, Spark, Tai-e). `AVal` mixes both today, and `Analyzer.fields` is keyed by `owner.name`, field-based in the frameworks' terms; option A step 1 is the move to field-sensitive keys, (object, field).
2. **Constants as objects.** WALA's `CONSTANT_SPECIFIC` policy makes each string literal an abstract object (`ConstantKey`), so value flow and object flow are one analysis. `MAX_CONSTS` stays as the bound.
3. **Merging policies by type.** WALA's `ZeroXInstanceKeys` merges the allocation sites of strings, throwables and primitive holders (builders, boxes), and of a type with more than 25 sites. Precision goes where it pays: per site for crypto objects, registry values and maps; merged for exceptions and builders. The 9,288 constants at `HashUtils` are the cost of neither policies nor contract models for builders and collections.
4. **Facts per JAR, resolution across JARs** (Doop). Allocations, moves, loads, stores, calls and returns extracted from a JAR don't depend on the rest of the SBOM, so they can be kept per JAR: what step 2.4's per-JAR cache by validation needs. The separation is borrowed, not Datalog.

Algorithms:
5. **Differences propagated over a pointer flow graph** (Spark, Tai-e, WALA): only new elements of a set travel along an edge, instead of re-interpreting methods until fields settle, which takes up to 10 rounds on some JARs today.
6. **Demand-driven queries walk backward and match field stores to loads, within a budget.** That is what `CryptoObjectGraph` does from the detections. WALA's unbounded queries are the failure to avoid; its result kinds (`SUCCESS`, `NO_MORE_REFINE`, `BUDGET_EXCEEDED`) are what to borrow. An exceeded budget, like an object of unknown origin, gives an explicit *unresolved* answer, and the report decides what it means.
7. **Container sensitivity, by contract.** WALA's 0-1-container CFA gives collections their own context, which `JCEMapper`'s map needs. WALA gets it by interpreting `HashMap`; `put` and `get` modeled as contracts give it without that cost.
8. **Dispatch on the receiver's allocation types, on the fly** (Spark, Tai-e). With origins for `new` sites, the backlog's *overriding dispatch in the object graph* follows, and so does `engineGetURI()` per `JCEMapper` subclass.
9. **Context where a pre-analysis says it pays** (Zipper, in Doop and Tai-e): a cheap pass finds the factories, wrappers and containers where precision is lost, and only those get context. It makes *context only where measured* computable. After step 1.
10. **Lazy properties with dependencies** (OPAL's FPCF): a property, such as a method's summary or a field's values, is computed when asked for and updated when what it depends on changes. A model for the per-method summaries in *Performance and operations*.
11. **Type filtering** (Spark, WALA's `ThisFilteringHeapModel`): points-to sets pruned by declared types and casts.

To avoid, from the WALA run: interpreting the JDK's internals (`LambdaMetafactory`, `DirectMethodHandle`; the CHA failure came from there), whole-program work before the first question, and synthetic entry points that allocate declared types only.

For the prototype of option A step 1: items 1, 2, 3 and 6. Then 5 and 8; 4, 7, 9 and 10 with their roadmap steps.

## Plan for our own engine (2026-11-29)

Where it starts:
- **Objects have origins.** `Analyzer` gives every `new` and every non-void call result an origin, its site id (`AVal.origins`), and `CryptoObjectGraph` builds its abstract crypto objects on them.
- **Fields ignore the object.** `Analyzer.fields` maps `owner.name` to one `AVal`, merging every store. A constructor's parameter kept in a field becomes an `AVal.StoredParam`, which detection resolves through every caller of the constructor (`resolveFromCallers`): the source of `JCEMapper`'s noise.
- **No single boundary.** Detection reads `AVal` directly (`consts`, `params`, `stored`, `origins`), asks the `CallResolver` for callers and `CryptoObjectGraph` for objects.

### The boundary

One interface detection asks, in the engine's place:

```java
public interface Flow {
    /** The constants argument index of a call may be, and where each is chosen. */
    Answer<Choice> values(CallSite site, int index, Path path);

    /** The abstract objects argument index (-1: the receiver) may be. */
    Answer<ObjectId> objects(CallSite site, int index, Path path);
}

public record Choice(Object value, Site chosenAt) {}
public record ObjectId(int site) {}
public record Answer<T>(List<T> resolved, Gap gap) {
    public enum Gap { NONE, UNKNOWN_ORIGIN, BUDGET, TOO_MANY }
}
```

- `values` takes over `CryptoEventDetector.values` and `resolveFromCallers`: constants in the method, from callers and from fields, each with the site where it's chosen, as `Callers.Hit` has it.
- `objects` takes over the `origins` that `CryptoObjectGraph.related` reads. `Path` stays the call string the graph uses (`CallChain` since 2026-12-06).
- `Gap` says why an answer is incomplete, which today looks the same as nothing to find.

Decided 2026-11-29:
- **An object of unknown origin gives nothing.** A field read on it adds no constants to the CBOM, and the reads are counted and logged per run, so that what is left out stays visible. It costs a library scanned alone the values its callers elsewhere would choose (the `Api` case below); within an SBOM, those callers resolve them. It follows the decision of 2026-11-28: a provision is reported where a reached use resolves to it.
- **The field-based table is kept for the measurement only.** During the prototype, a sound mode reports the field-based union as today, and each Keycloak difference between the two is reviewed. Then the table and the mode are removed, leaving one way to compute fields; the count of unknown-origin reads stays.
- **Budgets count steps, not time**: the call sites entered and the fields resolved for one question, with a fixed limit, so that results are the same on any machine and under any load (`ReproducibilityIT`). An exhausted budget gives `BUDGET`, treated as an unknown origin. The limit is set from Keycloak: measured with a very high one, then set well above the largest question, so that `BUDGET` marks an outlier, not routine work.

**As built (2026-11-29), the design differs from the plan above:** there are no `Place` types and no `Answer` with `UNKNOWN_ORIGIN`. Fields stay one value per field; what a read adds is which objects it was read on, as tags on the stored parameters (`AVal.StoredParam.objects`, typed as `AVal.Ref`: an allocation site, the receiver, or a key pending on a method's parameters). `Heap` holds the objects of an analysis and answers reads; `ObjectCalls` expands a tag into the constants chosen at the calls on its objects. A read of unknown origin gives nothing and is counted, as decided, rather than reported through a `Gap`. Budgets aren't built: no walk added is unbounded.

As built in step 1 (2026-11-29), the boundary covers values only: `Flow.values(CallSite, int)` returns `Values(local, fromCallers, gap)`. Detection uses the two kinds differently: constants chosen in the method are values of the call's own finding, split into variants; values from callers are findings of their own, located at the caller. So the answer keeps them apart instead of one list of `Choice`s. Objects already have a query API, `CryptoObjectGraph.related`, and values don't depend on the `Path`, so neither is part of it yet. `Gap` has `NONE` and `TOO_MANY` today; `UNKNOWN_ORIGIN` and `BUDGET` come with step 2.

Step 2 changes what `fromCallers` holds: a field stored from a constructor's parameter resolves through the calls that created the receiver's objects, not every caller of the constructor, so values stay located where they're chosen.

### Places and objects in the engine

```java
sealed interface Place {
    record StaticField(String field) implements Place {}
    record InstanceField(int object, String field) implements Place {}
    record ParamField(String method, int param, String field) implements Place {}
    record Returned(String method) implements Place {}
    // option A step 2: record MapEntry(int map, Object key) implements Place {}
}
```

- A field access on a receiver with known origins uses `InstanceField(o, f)` for each; on a receiver that is a parameter, `ParamField(method, p, f)`, e.g. `this.jceName = jceName` in a constructor; on a receiver of unknown origin, the read gives `UNKNOWN_ORIGIN`.
- **Field effects as summaries.** `Algorithm.<init>` stores its parameter 2 into `this.jceName`; at each `new Algorithm(...)` with origin `o`, `InstanceField(o, jceName)` takes that call's argument 2. Applied to the exact methods return values already flow through: constructors, static, private and final methods.
- Fields hold `AVal`s, constants and origins together, with `MAX_CONSTS` as the bound.
- **Merging policy, as data**: one object per type for throwables, `StringBuilder`, `StringBuffer` and boxes, and for a type with more than 25 sites in a JAR; per site otherwise.
- The field-based table stays beside it for the measurement, then goes (see the decisions above).

### Order

1. On a branch: the boundary over today's engine, output identical per occurrence (`FixtureConformanceTest`, `PipelineEquivalenceTest`, `ReproducibilityIT`, Keycloak per occurrence).
2. On the branch: places, summaries, the merging policy, `Gap` and step budgets, measured on Keycloak for time and heap against 13 s in 2 GB, each difference reviewed, `JCEMapper` (276 occurrences), `KeyUtils$KeyType` (72) and the 41 algorithms on one secret key by name, the default and sound modes compared; then the sound mode removed.
3. Maps by contract (option A step 2), as spec data, and the `w3c-xml-encryption` table read from xmlsec.

The branch is merged when step 2's measurement holds. The boundary's shape is part of what the prototype tests, so it doesn't go to `main` ahead of it.

### The precision cases, pinned (`HeapPrecisionTest`)

Each case pins today's result next to the precise one. It fails when the result changes, and says so when it became the precise one, so that the case is updated deliberately. Occurrences are located where a value is chosen, so the merging shows in the CBOM where a value never reaches a crypto API, as `JCEMapper`'s unused rows: an object whose value is a mere label, a factory's second object, a registry's other rows.

| Case | Today | Precise | Made precise by |
| --- | --- | --- | --- |
| Two objects of one class, one used as a label | both values | the used one | step 2 |
| A setter and a getter | nothing: a miss | the used one | step 2 |
| One factory method's objects | both values | the used one | caller context, if Keycloak shows it matters |
| A registry looked up with a constant key and with a document's | all rows | the constant key's row | maps by contract (step 3) |
| A library's object with no caller in its JAR | the value | nothing from the library alone; a provision, reported where another JAR's caller resolves it | step 2 |

The setter case is a miss today, not an over-approximation: the getter's value isn't resolved to the setter's callers.

## Step 2a: fields per allocation site, measured (2026-11-29)

What it does, on the `heap-abstraction` branch:
- **`StoredParam` knows its objects.** A field read on a receiver whose objects are known gives the field's stored parameters tagged with those objects' allocation sites. `Flow` resolves a tagged parameter through the calls on those objects among the analyzed methods, e.g. the constructor call after their `new`, located there. Objects without such calls there fall back to every caller of the storing method, as before.
- **What's put into one object isn't taken for another's** (2026-12-29). Where no call on a known object stores the value, the storing method's other callers count only if one may be calling it on that object: never for a constructor, as an object is constructed once, and for a setter, if a call's receiver may be the object, e.g. as a parameter. A getter called on an object that isn't made yet gives no value yet, rather than any object's, which would stay. And where it isn't known which object keeping any `Object` is read, e.g. a pair, only constants put into others are taken, and one unknown is reported where it's read. Before, a key store's type passed in Artemis' `Pair` was followed to everything put into any `Pair`, 278 false or doubled key stores on WildFly, 115 marked reached; tests are in `PackagingTest`.
- **Objects returned by exact methods are followed.** An exact method records the objects it returns, so a factory's result, or `getAlgorithm(uri)`'s, is the objects the method returns. Their set starts empty and grows over the fixpoint's rounds, as fields and returned constants do; a method returning one of its parameters keeps the field's value over all objects.
- **Objects only opaque calls return give nothing.** A read on what a call to a method that isn't analyzed exactly returns, e.g. a `Map.get` or a cache lookup, adds nothing, and is counted. The run logs the total: "Field reads on objects of unknown origin, which give nothing".
- **Unchanged for now:** reads on `this`, on parameters, on objects read from fields, and on unknown values get the field's value over all objects. `-Dcryptid.mergedFields=true` gave the earlier behaviour everywhere, for the comparison; it reproduced `main`'s CBOM at every step, and was removed on 2026-11-29 once the differences (348 occurrences, all xmlsec's catalog) were reviewed.

Keycloak 26.8.2, against `main`, per occurrence:
- **276 occurrences fewer, all at xmlsec's `JCEMapper.java`, and nothing else changed.** They are the 72 registration lines of `registerDefaultAlgorithms`, which every lookup through `translateURItoJCEID` resolved to. 45 assets had no other occurrence and leave the CBOM (725 to 680): 3DES, Camellia, SEED, RIPEMD160, WHIRLPOOL, RSA-PSS variants and the like, xmlsec's catalog. All 100 assets with an occurrence there were marked reached, through xmlsec's initialization. Keycloak doesn't choose these rows (see the roadmap's `JCEMapper` findings).
- **37 reads of unknown origin in 4 artifacts**, in the methods the pipeline interprets: xmlsec's 5 `JCEMapper` lookups (only `translateURItoJCEID` fed findings), Netty's `CipherSuiteConverter.toOpenSsl` (a cache lookup of the same shape), 16 in Bouncy Castle's ML-DSA, Dilithium, NTRU and Hawk engines, 15 in mssql-jdbc. None but the `JCEMapper` reads fed findings.
- **The sound mode is `main`'s CBOM**, per occurrence.
- **Time and memory unchanged:** about 25.7 s and 2.4 GB resident, as `main`.
- Unit tests pass; the fixture conformance is unchanged (239 of 284 matched, 12 unexpected).

`HeapPrecisionTest` after 2a:

| Case | Before | After 2a | Precise |
| --- | --- | --- | --- |
| Two objects of one class, one used as a label | both values | **the used one** | the used one |
| A setter and a getter | nothing | nothing | the used one |
| One factory method's objects | both values | both values | the used one |
| A registry looked up with a constant key and with a document's | all rows | **nothing** | the constant key's row |
| A library's object with no caller in its JAR | the value | the value | nothing from the library alone |

Not changed by 2a: `KeyUtils$KeyType` (72 occurrences) and the 41 algorithms on one secret key are other patterns. Not built yet: budgets, since no new walk is unbounded (`Flow`'s resolution visits each stored parameter once); reads on `this` and on parameters resolved through the callers' objects, which the library case needs; maps by contract, which the registry's constant key needs.

## Step 2b: reads on the receiver, measured (2026-11-29)

What it adds:
- **`this` is marked** (`AVal.self`). A field read on it gives the stored parameters tagged with the receiver (`AVal.RECEIVER`). At a call to an exact method, e.g. a getter, the tag is replaced with the call's receiver objects; for objects only opaque calls return it gives nothing, counted as above. A tagged value stored into a field is untagged, since its receiver is no longer the method's.
- **`Flow` sees the whole closure** the pipeline interprets, not only the candidate methods, so that the calls creating the objects are found where they are, e.g. an enum's `<clinit>`. An enum constant read from its static field is the object `<clinit>` allocates.

Keycloak 26.8.2, against step 2a:
- **72 occurrences fewer, all at xmlsec's `KeyUtils.java`, and nothing else changed.** They are the lines of the `KeyType` enum's constants: `generateEphemeralDHKeyPair` calls `KeyType.getByOid(oid).getName()`, and `getByOid` returns a stream's `findFirst().orElse(null)`, an opaque result. Against `main`: 348 occurrences fewer, 725 assets to 650.
- **55 reads of unknown origin in 6 artifacts**, smallrye-private-key-pem-parser and JGroups added; neither changed the CBOM.
- **The sound mode is `main`'s CBOM**, per occurrence. Time and memory unchanged, about 24 to 25 s and 2.4 GB.
- Unit tests pass; the fixture conformance is unchanged. `HeapPrecisionTest` gains the enum case: a getter on a constant gives the constant's own value, and on a lookup's result nothing.

The 41 algorithms on one secret key were xmlsec's secret keys merged into one asset, which depended on every algorithm `JCEMapper` resolved. Assets merge by content over the SBOM, so it is the generic `secret-key`: on `main` it depends on 192 algorithms, after 2b on 176. The rest is the union over its 312 occurrences, the backlog's *dependencies per occurrence*, not merged fields.

## Step 3: maps by contract, measured (2026-11-29)

What it adds:
- **Contracts as data**, `map-contracts.yaml`: `put`, `putIfAbsent`, `get` and `getOrDefault` of `Map` and the JDK's maps, with their key and value arguments.
- **Entries.** A put into a map object stores the value's objects under each constant of the key, or under any key if the key isn't known. A get with constant keys returns the objects stored under them and under any key; with a key that isn't known, nothing, as for any object of unknown origin.
- **Keys passed as parameters.** A lookup keyed by a parameter, as `getAlgorithm(uri)`'s, is resolved where its method is called with the caller's arguments, through exact methods, e.g. up to a caller of `translateURItoJCEID` passing a constant. Where no call resolves it, at the API's call, it gives nothing.
- **The closure** takes the methods putting into maps held in fields the methods read, of a map type, e.g. `registerDefaultAlgorithms`. Taken for every field such methods read, the closure grew sevenfold (25,193 methods interpreted for questions about callers instead of 3,793, and 4 s more on Keycloak), so it's limited to fields declared of a map type.
- **Tagged parameters across JARs.** A caller in another artifact, which `DemandCallIndex` interprets with that artifact's analyzer, may pass a field of objects of known sites, e.g. xmlsec's own subclasses passing `translateURItoJCEID(URI)`. `Callers.resolve` resolved such a parameter through every caller of the storing method, all of `JCEMapper`'s rows again (78 occurrences); dropping it instead lost 37 real findings (Keycloak's PBKDF2 hash provider factories, webauthn4j's `MessageDigestAlgorithm`, Bouncy Castle's MTC builders). The site is now built with the parameter expanded through the calls on its objects in the caller's artifact (`Flow.ObjectCalls.expand`, `Callers.Arg.chosen`), as `Flow` does in the scanned one.

Keycloak 26.8.2:
- **The CBOM is step 2b's, per occurrence**: maps add no finding and remove none. Keycloak doesn't look `JCEMapper` rows up with constant keys, as found on 2026-11-28; `HeapPrecisionTest`'s registry is now precise.
- **81 reads of unknown origin in 6 artifacts.** Time and memory as before: about 25 s, 3,781 methods interpreted for questions about callers, 2.4 GB.
- **The sound mode is `main`'s CBOM.** Unit tests pass, the fixture conformance is unchanged.

`HeapPrecisionTest` now:

| Case | `main` | Branch | Precise |
| --- | --- | --- | --- |
| Two objects of one class, one used as a label | both values | the used one | the used one |
| A setter and a getter | nothing | nothing | the used one |
| One factory method's objects | both values | both values | the used one |
| A registry looked up with a constant key and with a document's | all rows | the constant key's row | the constant key's row |
| A library's object with no caller in its JAR | the value | the value | nothing from the library alone |
| An enum's getter on a constant and on a lookup's result | both constants | the constant's | the constant's |

Left: the setter, whose getter isn't an exact method; factories, which need a caller's context; the library case, reads on `this` at the API's call resolved through the callers' objects; budgets; the `w3c-xml-encryption` table read from xmlsec's registrations; and the sound mode's removal once the differences are reviewed.

## Step 4: the `w3c-xml-encryption` table read from xmlsec (2026-11-29)

Decided 2026-11-29: **the spec says where a name table is, the analyzed code gives its rows.** The rows are read from the copy of the registry's class each scanned artifact sees, wherever an analyzed artifact has it: xmlsec, a shaded copy, a fork under other coordinates. Not from the SBOM's metadata, and with nothing to read, a name of the table translates to nothing.

What it adds:
- **`registries` in `crypto-api-specs.yaml`**, beside the hand-maintained `names`. A value's `names` may name a registry. `w3c-xml-encryption` is now xmlsec's `JCEMapper.algorithmsMap`: the name is the registered `Algorithm`'s `jceName`, the key size its `keyLength`, put into the name for `AES` and `AESWrap` (`AES_128/CBC/ISO10126Padding`, `AESWrap_128`), the translators' format. One correction stays: `rsa-oaep-mgf1p` is `RSA/ECB/OAEPWithSHA1AndMGF1Padding`, MGF1 with SHA-1, which xmlsec sets in an `OAEPParameterSpec` and registers as `RSA/ECB/OAEPPadding`. The spec file carries no comments (it's in the mapper's layout, `RuleSpecDriftTest`), so these reasons are kept here.
- **`Analyzer.readRegistry`**: interprets the methods putting into the map, the writers of the value fields and their class's constructors, and reads each registered object's fields through the calls that created it.
- **Constructor delegation**: `Flow.ObjectCalls` follows the calls a constructor makes on its own receiver, e.g. `this(requiredKey, jceName, 0)`, with the outer call's arguments, the values located at the outer call.
- **`RegistryTables`**, per run: each registry read once per copy of its class, logged ("Read 72 names of w3c-xml-encryption from org.apache.santuario/xmlsec/3.0.6"), given to each artifact's detection through `RegistryNames`.

Against the hand table's 22 rows: all 22 URIs are in xmlsec 3.0.6's registry with the same names in that format, but for the correction. xmlsec registers 73 URIs, 72 with a JCA name (`xmlenc#dh` has none); the 50 not in the hand table are signature, MAC and digest URIs, which `XMLCipher` doesn't take.

Keycloak 26.8.2: the CBOM is step 3's, per occurrence, with the table read from xmlsec instead of the spec; about 26 s. Unit tests pass; `BytecodeScannerTest` now detects XML encryption against a stub xmlsec with a registry, through the library API.

## Refactoring after step 4 (2026-11-29)

No output changed: Keycloak's CBOM per occurrence, the unknown-origin count and the registry read are step 4's.
- **The sound mode is removed**, as decided once its differences were reviewed.
- **`Heap`** holds the heap model `Analyzer` had grown: allocations, exact and opaque call results, returned objects, map entries, lookups and pending keys, reads and the substitution at exact calls. `Analyzer` is the interpreter, the fixpoint, the closure and registry reading (1,547 lines to 1,243; `Heap` 412).
- **Typed references** (`AVal.Ref`: `Alloc`, `Receiver`, `PendingKey`) replace the ints in `StoredParam.objects`, ordered and printed as those were, so that the order stored parameters are kept in at the bound of 16 is unchanged.
- **One substitution**, `AVal.inCaller(args)`, replaces three copies of "a callee's value in the caller's terms".
- **`ObjectCalls`** is a class of its own, and the scanner passes `CandidateMethods` to detection instead of its parts.
- **A regression test** for the case only Keycloak caught: a caller in another JAR passing a field of an object it created (`BytecodeScannerTest.resolvesFieldsOfObjectsCallersInOtherJarsPass`), which reports both values without the expansion at the caller's site.

## Step 5: dispatch by allocated class, and factories (2026-11-29)

What it adds:
- **Dispatch by the class a receiver's objects are.** A virtual call whose receiver's objects are all of known allocation sites, of classes resolving the method to the same analyzed implementation, runs that implementation: its returned value and its reads on `this` reach the call as an exact method's do. The closure takes the methods a call may dispatch to that return a `String` or an `int`, the values specs read, so that it grows little (4,554 methods interpreted for questions about callers on Keycloak, instead of 3,781).
- **One level of context for factories.** An object an exact call returns from its own `new` keeps that call (`AVal.Alloc.via`): its field's stored parameters resolve through the factory's parameters to that call's arguments, chosen and located there. A factory calling a factory keeps no context.

`HeapPrecisionTest`: the setter case, a miss before, is precise, the getter dispatched by the receiver's class; the factory case is precise. Keycloak 26.8.2: the CBOM is step 4's, per occurrence, in about 24 to 26 s; unit tests pass, the fixture conformance is unchanged.

| Case | `main` | Branch | Precise |
| --- | --- | --- | --- |
| Two objects of one class, one used as a label | both values | the used one | the used one |
| A setter and a getter | nothing | the used one | the used one |
| One factory method's objects | both values | the used one | the used one |
| A registry looked up with a constant key and with a document's | all rows | the constant key's row | the constant key's row |
| A library's object with no caller in its JAR | the value | the value | nothing from the library alone |
| An enum's getter on a constant and on a lookup's result | both constants | the constant's | the constant's |

## Step 6: reads on the receiver resolved through the callers' objects (2026-11-29)

What it adds:
- **A question for callers, `CallResolver.resolveOnReceiver`.** A field read on `this` at the API's call resolves through each call to the method, in any JAR: the caller's analysis replaces the receiver with the call's receiver objects (`Heap.onCall`) and expands them through the calls on those objects in its artifact, as far up as receivers are passed on. A method no analyzed code calls gives nothing; a receiver whose objects aren't known gives every caller of the storing method, as before. `Callers.resolveOnReceiver` is shared by `DemandCallIndex` and the tests' reference `CallIndex`.
- **Methods returning their receiver**, as interpreted, make a call's result the receiver's objects (`Heap.receiverResult`): a builder's setters, e.g. JGroups' `new SslContextFactory().sslProtocol("TLS")...build()`. The closure takes the methods returning their own class.
- **Callbacks only the JDK calls keep the earlier answer** (decided 2026-11-29, until provider resolution). A method nothing analyzed calls, which overrides a JDK method, e.g. a provider's `engineGenerateKey`, gives every caller of the storing method. Without this, 398 occurrences in 181 of Bouncy Castle's provider classes left the CBOM (127 assets), SPI implementations the JCA creates from registrations and only the JDK calls; 224 of them marked reached. Provider resolution is to bring back those reached uses resolve to, and no others.

Keycloak 26.8.2: the CBOM is step 5's, per occurrence, in about 24 s. `HeapPrecisionTest`'s library case is precise; `resolvesFieldsSetFromConstructorParameters` reports the object `hash` is called on only. Unit tests pass, the fixture conformance is unchanged.

All six cases of `HeapPrecisionTest` are now precise.
