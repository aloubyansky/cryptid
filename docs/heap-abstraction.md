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
