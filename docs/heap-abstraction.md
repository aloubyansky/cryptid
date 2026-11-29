# Heap abstraction: our own engine or a framework

The research step 3b of the [roadmap](roadmap.md) set on 2026-11-29 (*Direction: a heap abstraction*). Objects named by allocation site, fields per object and collections by contract are the direction; this record decides what builds them. The criteria are the roadmap's. Status stays in the roadmap, findings are recorded here as they come in.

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
