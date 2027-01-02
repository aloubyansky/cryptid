# Design modelling

A review of cryptid's shape, from the outside in, looking for the simplest shape that still processes efficiently and finds accurately. Started 2026-12-16 on branch `design-modelling`, from `worklist-integration` at `64cb943`; rebased on `main` at `74cc386` on 2026-12-26. No code changes yet: this document tracks what we see, what we'd change and what we decided.

## How to read and use this

We zoom in one level at a time. At each level:

- **As is**: what the code does and how it's shaped, from reading it.
- **Observations**: where the shape is harder than what it does.
- **Candidate shape**: what it could look like, with what it costs.
- **Status**: `open`, `decided`, `done` or `dropped`, with the decision recorded in [Decisions](#decisions).

What we aim for:

1. **Plain at every altitude.** The top level reads as a few named steps. Each step, opened up, reads as a few named steps of its own. A reader never meets a detail before the concept it belongs to.
2. **Efficient.** Interpret only what a question needs, and allocate with care on per-item paths (no temporary collections or string building per item). It has to hold on a first run, without relying on the cache.
3. **Accurate.** Findings don't depend on thread timing or the order questions are asked in. Every limit leaves a mark rather than dropping silently.
4. **Clear names.** A class is named for its role, not its history. One concept has one name, one representation and one naming convention.
5. **Javadoc says the contract**: what goes in, what comes out, what may be absent and why. Code comments say why something happens at that exact point.

The shape is also the foundation for the coming work on the result's quality ([roadmap](roadmap.md)). Agreed 2026-12-27, it should guarantee:

1. **Each method has one interpretation**, which anything in the program can ask for.
2. **Objects are followed like values**, whatever the packaging or dispatch.
3. **A finding keeps its own relations**: which key, which algorithm, which provider, at that place.
4. **Nothing is lost silently** between a finding and its assets.
5. **New sources**, such as configuration, can supply values without changing detection.

sonar-cryptography is to be replaced, so its limits must not shape what's decided here: [its limitations and the design rules](sonar-cryptography.md#keeping-it-out-of-our-design).

Open calls are made [one at a time](#decisions), each with options, costs and a recommendation.

## Level 0: what cryptid does

> Given the artifacts of an application, cryptid finds the cryptography their bytecode uses, says where it is chosen and whether the application can reach it, and reports it as a CycloneDX CBOM.

```mermaid
flowchart LR
  in[/"artifacts<br/>(SBOM → JARs)"/] --> prog["Program<br/>classes, hierarchy, calls"]
  prog --> values["Values<br/>what arguments may be,<br/>across methods and artifacts"]
  values --> find["Findings<br/>calls to crypto APIs,<br/>objects, events"]
  find --> assets["Assets<br/>algorithms, keys, protocols,<br/>with occurrences"]
  prog --> reach["Reach<br/>entry points, the walk,<br/>availability"]
  reach --> inv
  assets --> inv["Inventory"] --> cbom[/"CBOM"/]
```

These six nouns are the vocabulary we test every lower level against:

| Noun | What it covers |
| --- | --- |
| **program** | the classes, their hierarchy and their calls, read from the artifacts without interpreting them |
| **reach** | what of the program can run: entry points, the walk from them, and availability |
| **values** | what arguments, fields and results may be, across methods and artifacts |
| **finding** | one use of cryptography in the code: a crypto *object* to report, with the objects linked to it |
| **asset** | an algorithm, key, other material or protocol the application uses, wherever it uses it, with its occurrences |
| **inventory** | the assets of all artifacts, with how each occurrence is reached |

A finding holds **crypto objects**. A crypto object states **asset content**. The inventory merges equal content into **crypto assets**, with an occurrence for each place. So each side has words of its own (2026-12-27):

- The code: *finding*, *object*, *event* (a call on an object), *link*. An object is identified by where it's created.
- The CBOM: *content*, *asset*, *occurrence*, *dependency*. An asset is identified by what it is.

 Providers and service names are supporting concepts, not nouns of this level.

Today the code's vocabulary is phases ("phase A", "phase B") and mechanisms ("scan", "prepare", "closure", "call index") more than these nouns. The code itself works; what's missing is that a reader can't find these nouns in it.

Names that follow from it:

- `CryptoObject` is an object of a finding (D8). `CreationSite` is a site in a method with the calls on what it creates; `CryptoCallIndex`, until 2026-12-27 `CryptoObjectGraph`, finds them and follows objects between methods, for one artifact's detection.
- `AssetContent` is an asset's name and properties, which decide equality. `CryptoAsset` is that content with its occurrences and dependencies. No class is called just `Asset`.
- `CryptoEvent` is one call on an object. `Finding` is a graph of them; `Detection`, a tree node holding all calls of one API on an object, went with the trees on 2026-12-28.
- `ProviderRegistrations` has a private nested class `Program`, to rename when the program model takes that name.
- `AssetOccurrence.Reach`, in the API, is how one occurrence is reached. The run's value for the whole program needs a name of its own (D2).

**Status**: decided (D0).

## Level 1: the public API

### As is

```text
Cryptid.builder().cacheDirectory(dir).build()        // loads specs once; thread-safe
   .analyze(AnalysisInput, AnalysisOptions)            // -> CryptoInventory

AnalysisInput   artifacts (InputArtifact: coordinates, jar, dependencies?, application),
                entry points, instantiated classes
AnalysisOptions threads, rescan, reachability
CryptoInventory artifacts (ArtifactAnalysis), assets (CryptoAsset -> AssetOccurrence -> CodeLocation),
                entry points, providerJdk
```

### Observations

- **The shape is good**: one entry point, an immutable input, options, and an immutable result. It is plain at this level, and it should stay the reference for how lower levels look.
- `Cryptid → AnalysisEngine → AnalysisRun` is two hops for one call. `AnalysisEngine` only holds the specs and constructs a run. `AnalysisRun` also loads default entry-point specs itself (`EntryPointSpecsHolder`), so the specs are loaded in two places. `AnalysisEngine` passes its own, so the default is loaded only through the other constructor.
- `CryptoInventory.Builder` is public API. Through it the result model also takes on the internal job of merging: four `occurrence` overloads, `reachability(Function)`, `availability(Function)`, and `addAssets(List, Predicate)` for provider filtering. A consumer only reads an inventory. Merging, with its location → reach and location → missing-classes functions, is the analysis's work.
- `ArtifactAnalysis` counts `classes`, `findings` and `failedMethods`. It doesn't count what limits left open (capped methods, unknown-origin reads), and those only reach the log. If accuracy matters to a consumer, those counts belong in the result next to the others.

### Candidate shape

- `Cryptid` holds the loaded specs (crypto API, implementation and entry-point specs) as one `Specs` value and constructs `AnalysisRun` directly. `AnalysisEngine` goes away. Done 2026-12-26: `Specs.load()` is the only place an analysis's specs are loaded, and `BytecodeScanner` is given them rather than loading its own.
- `CryptoInventory.Builder` stays in the API, reduced to creating content: assets, occurrences, dependencies, artifacts and entry points, for anyone producing an inventory to write a CBOM from. Merging scans is internal, `InventoryMerge`. This revises, 2026-12-27, the decision to hide the builder: that would take `CryptoInventory` and `CryptoAsset` becoming interfaces, since assets are filled in by package-private methods that `InventoryJson` and `AssetCollector`, in other packages, need the builder for. It remains possible, the merge step being the same.
- `ArtifactAnalysis` gains the limit counters, or a `limits` record.

**Status**: decided (D1), in three parts: `AnalysisEngine` dropped (done); the builder kept, without its merging methods (done); the limit counts after D3, which leaves one count of capped methods where phase B and the call index now each have one.

## Level 2: one analysis run

### As is

`AnalysisRun.run()` (≈600 lines in one class) does, in order:

1. Read cached per-artifact results (parallel).
2. **Phase A** (`read`): list class names. Then build `Hierarchy` and `CallGraph` by asking `BytecodeScanner.read` per artifact (parallel), detect entry points, compute `Availability`, walk reachability, and build a `DemandCallIndex`.
3. Read provider registrations, `ServiceNames` and `RegistryTables`.
4. **Phase B** (`scanner.scan` per artifact, parallel): prepare candidates (one `Analyzer` per JAR), detect, model, and collect into an `ArtifactScan`. Write the result to the cache.
5. Provider resolution over all scans.
6. Merge into `CryptoInventory`, passing reachability and availability as functions over `CodeLocation`.

What a step produces, a later step reads back from nullable mutable fields: `entryPoints`, `applicationArtifacts`, `reachableEntryPoints`, `reachability`, `availability`, `registrationsCache`, `jdkRegistrations`, `providerJdk`.

### Observations

- The steps exist, but they aren't values. Whether `reachability` is set depends on whether phase A ran, whether reachability is on, and whether there were application artifacts. You can't tell from `run()`; you have to trace the side effects.
- Caching is interleaved with the work instead of wrapping it: what is cached decides, in the middle of `run()`, which later steps have something to work on. `registries` is `null` when every artifact is cached.
- **A cached run could differ from a first run** (a bug, fixed 2026-12-26). When every artifact was cached and none was marked as the application's, phase A was skipped, and with it reachability, availability and the failure without entry points: an occurrence `REACHED` in the first run was `UNKNOWN` in the second. Phase A now always runs (`CryptidTest.cachedResults*`).
- Logging and timing take about a third of the method bodies and break up the flow.
- Methods are identified as `owner.name+descriptor` strings and converted with `replace('.', '/')` at each use (`unavailable`, `walk`). The call graph has an `int` id for every method, but the run doesn't use it.

### Candidate shape

A run reads as its steps, each returning an immutable value:

```java
CryptoInventory run() {
    Program program = Program.read(artifacts);                      // classes, call graph, declarations, missing refs
    ProgramReach reach = ProgramReach.of(program, input, options);  // entry points, walk, availability; fails early without entry points
    List<ArtifactScan> scans = scan(program, cache);                // cached, or interpreted
    Served served = Providers.resolve(scans, reach);
    return InventoryMerge.merge(scans, reach, served);
}
```

- `Program` replaces the loose `Hierarchy` + `CallGraph` + `views` + `allClasses` + `byPath` set. It's also where the "copy of a class an artifact sees" preference rule lives (today `AnalysisRun.preference`).
- `ProgramReach` owns reachability, availability and the entry points to report. "Off" and "no application artifacts" become values of it, not `null` fields. It isn't called `Reach`, since the API has `AssetOccurrence.Reach` for one occurrence.
- Cache handling sits at the edges (read before, write after each scan). The program is always read: the cache saves interpretation only. Service names and registries are read only when an artifact needs scanning.
- Timings and counts go to one run log, written by the steps or from their results.

Costs: a fully cached run with no application artifact, `--no-reachability` included, now reads the program, which runs with application artifacts did already. Alternatives considered: skipping only with reachability off (still loses availability), and caching reach and availability too (a second cache format, with entry points and options in its keys).

`Program` is done, 2026-12-26. `Program.read` takes over from `AnalysisRun.read` and `BytecodeScanner.read`, whose overloads are gone; `DemandCallIndex` is given a `Program` rather than its parts, and the tests that read JARs read programs too. Running a step over the artifacts in parallel is `Parallel`, in a package of its own, `util`, which depends on nothing of cryptid: the CLI, allowed only the API otherwise, had a copy of it. The CBOMs of Jenkins, Keycloak and WildFly are identical to those before. Artifacts are a list, since `ArtifactCoordinates.path()` leaves the type out: a WAR and a JAR of one name share a path, and `Program.artifact(path)` gives the last, as the maps it replaces did.

`ProgramReach` is done, 2026-12-26: `ProgramReach.of(program, input, options, specs)` takes over entry points, availability and the walk from `AnalysisRun`, five of whose mutable fields are gone. It answers by location, `at` (how the code is reached) and `missingFor` (the missing classes it can't run without), after the program is closed too. With reachability turned off, `at` says unknown and `isKnown()` is false, which provider resolution asks. `Availability` moved to `reach`, which no longer depends on `bytecode`, and is found with `Availability.of(program)`; `EntryPointDetector` takes the program's artifacts.

`Served` is done, 2026-12-27: `Providers`, a program's security providers, reads each one's registrations once, gives the service names scans need and resolves the reached uses to a `Served`, the classes serving them and the JDK consulted; not known, with reachability off or nothing to ask, is a value too. `AnalysisRun` has no mutable field left. The provider classes moved to `jca`, except `RegistrationsCache`, which stays with the run's other caching in `analysis`, as it needs `CacheKey`: `Providers` is given how to read registrations.

The scanner per run is done, 2026-12-27: `new BytecodeScanner(specs, program, values, names)` and `scan(artifact)`, which production uses; `names` gives an artifact's `RegistryNames` by its view of the classes. It isn't created when every scan is cached.

The merge is done, 2026-12-27: `InventoryMerge.merge(scans, reach, served)`, in `analysis`, merges assets of equal content, leaves out occurrences of provider classes known to serve nothing, and gives each occurrence its reachability and missing classes, looked up once per location. `CryptoInventory.Builder` lost `add`, `addAssets`, `reachability` and `availability`, and gained an `occurrence` taking all that is known of one.

**Status**: decided and done (D2).

## Level 3: the subsystems

Line counts from `src/main/java` (26,396 lines at `74cc386`). `bytecode` is the largest package: 37 files, ≈14k lines.

```mermaid
flowchart TB
  subgraph program["Program (read once, no interpretation)"]
    JarCache --> JarIndex --> Hierarchy & CallGraph
    JarIndex --> JarModels
    Hierarchy --> Types
  end
  subgraph values["Values (interpretation)"]
    Analyzer --> MethodInterpreter & Heap & Worklist
    MethodInterpreter --> Frame & MeetingPoints & Operations & Store
    Operations --> AVal
  end
  subgraph cross["Across artifacts"]
    DemandCallIndex --> Workers & Callers & Analyzer
    Flow --> DemandCallIndex
    JarMethods --> DemandCallIndex
  end
  subgraph detect["Findings"]
    CryptoDetector --> FindingBuilder --> CryptoCallIndex --> MethodSummary
    CryptoDetector --> Flow
    CryptoDetector --> CryptoApiMatcher
  end
  subgraph model["Assets"]
    StatedAssets --> TranslatedAlgorithms --> CryptoAssetModeler
    TranslatedAlgorithms --> AlgorithmNodes
    AssetCollector --> StatedAssets
  end
  scan["BytecodeScanner"] --> Analyzer & CryptoDetector & StatedAssets & AssetCollector
```

### 3.1 Program model: `JarCache`, `JarIndex`, `JarModels`, `Hierarchy`, `Types`, `CallGraph`

**Observations**

- There are three views of class structure: `Hierarchy`, `Hierarchy.View` (one artifact's preference), and `Types` (a view plus the JDK, in sonar-java's binary names, `javax.crypto.Cipher`). Elsewhere names are internal (`javax/crypto/Cipher`), so conversions run in both directions in at least 10 classes.
- Methods have two identities: `int` in `CallGraph`, `MethodSource` and `Worklist`, and `String` (`owner.name+descriptor`) in `Analyzer`, `Callers`, `ExternalReturns`, `CallResolver` and `DemandCallIndex`, which mention the string form 60+ times in javadoc alone. String keys get rebuilt by concatenation on hot paths (e.g. `Analyzer.analyze` builds one per method).
- Reading a program walks each method's code once, for the call graph (`GraphFacts`) and for the value analysis (`JarIndex`). `JarModels` is that index as whoever interprets in one JAR asks it, and parses a class when one of its methods is interpreted.
- `Analyzer` still passes some of `JarModels` through (`classInfos`, `methodsCalling`, `closure`, `withCallers`).

**Candidate shape**

- One naming convention inside the engine: internal names, converted once at the edge to the result model (`CodeLocations`) and to sonar-cryptography (`Types`' matching API).
- One method identity after the program is read: an `int` from the program's method table, valid for the run, with the string form only at the edges (specs, logs, cache files). This touches memory and speed on hot paths, so it needs measuring (D5).
- `Analyzer` stops passing `JarModels` through: whatever needs structure asks the program.

### 3.2 Values in one artifact: `Analyzer`, `MethodInterpreter`, `Reads`, `Heap`, `AVal`, `Worklist`, `DependencyOrder`

**As is.** `MethodInterpreter` (824) interprets one method over `AVal`s, reading what's known through `Reads`; what operations give for values is in `Operations`, and what the method stores is part of the result, as `Store`s. `Analyzer` (1,530) applies them and runs the fixpoint over an artifact's methods and has these roles:

1. the fixpoint: units, reads, `changed`, the cap, `PENDING` handling (`Fixpoint`, `interpret`, `run`);
2. the cross-artifact protocol: question bits (`ask`, `spread`, `questionsOf`, `questionsOfField`, `workers`);
3. export: publishing summaries and static fields to other artifacts (`export`, `exportField`, `onExported`, `onExportedField`, `exportedSummary`);
4. specialization: re-interpreting with bound constants (`Specializer`, `MethodInput`, `callsGiven`, `returnGiven`, `combinations`);
5. enum ordinals and switch maps (inside `Specializer`, used by both environments);
6. registry reading (`readRegistry`), which belongs to the specs' registries;
7. pass-throughs to `JarModels` (above), and the candidate search (`methodsCalling`, `closure`, `withCallers`).

It has one public mutable field (`interpretations`) and one public counter that's a field rather than a method (`failedMethods`).

**Observations**

- `Reads` has two implementations, inner classes: `SettledReads` gives what's found as it is, and `FixpointReads` extends it, noting what's read and queuing what isn't made yet.
- `AVal`'s javadoc says it holds three kinds of fact, while its record also carries `selectors` and `causes`; `docs/architecture.md` says four. The class says less than it holds.

**Candidate shape**: `Analyzer` as a small facade over named parts. Names are proposals:

| Part | Role | From |
| --- | --- | --- |
| `Fixpoint` | worklist-driven interpretation of an artifact's units to a fixpoint, with the cap | `Analyzer.Fixpoint` + `interpret`/`run` |
| `Questions` | question bits on units, spread through reads | `ask`, `spread`, `questionsOf*` |
| `Exports` | what other artifacts read: summaries and static fields, published on change | `export*`, `onExported*` |
| `Specializer` | interpretation with bound constants, cached | inner `Specializer` |
| `EnumFacts` | ordinals, switch maps | inside `Specializer` |
| `RegistryTables` | reading a registry's map | `readRegistry` → `scan.RegistryTables` |

**Status**: open (D4). Behaviour-preserving. The tests that pin interpretation counts and results (`WorklistTest`, `ExternalOrderTest`) are the safety net.

#### The value analysis designed afresh (D20, proposed 2026-12-29)

What it would be if written today, knowing what we know, held to the [aims and the five guarantees](#how-to-read-and-use-this). It isn't a plan: how to get there is decided after the shape is. All mechanisms [found needed](quality-plan.md#which-mechanisms-are-needed-measured-2026-12-29) have a place in it.

**What today's shape costs**

The classes follow how the analysis grew: within a method, within a JAR, over all JARs; first for values, then for objects. So each question is answered again at each stage:

| Question | Answered today in |
| --- | --- |
| Which methods may a call run? | six places: `JarModels` (`isExact`, `isDispatchable`, `overrides`: in one JAR), `MethodInterpreter` (`dispatch`, `externalDispatch`, `union`), `DemandCallIndex.resolveDispatch`, `Callers.dispatchSources` (from a method to its calls), `MethodSource.target` (the exact signature, for objects), `CallGraph.dispatch` (for reachability) |
| By which calls did it come here? | four types: `Route`, `CallerWalk.Way`, `CallChain`, and `AVal.Alloc.via` for one level |
| Where does it come from, between methods? | four walks: `CallerWalk`, `MethodInputResolver`, `ObjectCalls.expand` (on the heap since step 4 of D26), `CryptoCallIndex` |
| What changed, and who read it? | twice: `Worklist` with `Fixpoint` within a JAR, `Workers` with `Published`, subscribers and question bits between JARs |
| What is in this class? | once since step 1 below: `Program.read`; before, each JAR's analyzer read it again, for its index |

The last one is measured, on Keycloak: 80,102 classes, of whose 759,790 methods 35,365 (5%) are interpreted.

| | |
| --- | --- |
| Live heap once the program is read | 0.26 GB |
| Live heap at the end of the scan | 2.0 GB |
| of this, the engine's own classes: values, call sites and the like | 0.05 GB |
| of this, class files, at most | 0.34 GB |
| Processor time reading and indexing the program | 24% |
| Processor time indexing and screening the same classes again for the analysis | 29% |
| Processor time interpreting | 31% |
| Processor time following values and objects between methods | 2% |

Measured apart, the second read's result is 1.2 GB: 0.7 GB are indexes of all methods and fields by name, the rest class files and their models. What else is kept, about 0.5 GB, are the analyzers' tables.

**Five ideas**

1. **The program is read once**, and what the analysis needs to know of all classes is recorded then: calls, fields read and written, objects created. Methods, fields and classes are numbers from there on. A class's bytes are read again only to interpret one of its methods.
2. **The unit is the method, not the JAR.** One table of facts for the program, one record of who read what. A JAR says where code is reported and which copy of a class it sees, which a method's number includes.
3. **Interpreting is a function**: a method's code and the facts it reads give an immutable result, with what it stores as part of it. The engine applies the result. Interpreting with a caller's constants is the same function, its stores not applied.
4. **Facts only grow, and are asked for in rounds.** A round interprets all that a set of methods depends on, until nothing changes; then it's final. Between rounds nothing is running, so whoever reads the facts needs no locks and sees no half answers.
5. **Following is apart from interpreting.** Interpretation says what a method does in its own terms; where a parameter comes from and where an object goes is asked afterwards, over final results.

**The parts**

```mermaid
flowchart TB
  detect["<b>Detection</b><br/>findings, and what each call is given"]
  origins["<b>Origins</b><br/>where a value was chosen"]
  uses["<b>Uses</b><br/>what is called on an object"]
  facts["<b>Facts</b><br/>what is known of each method, field and object"]
  interp["<b>Interpreter</b><br/>one method, over facts"]
  ops["<b>Operations</b><br/>what an operation gives for constants"]
  program["<b>Program</b><br/>classes, methods, fields;<br/><b>Calls</b>: what a call may run, what may call a method"]
  detect --> origins & uses
  origins --> facts & program
  uses --> facts & program
  facts --> interp
  interp --> ops & program
```

Arrows go down only. The interpreter reads facts through an interface of its own, `Reads`, so it doesn't know who keeps them.

```java
/** Read once, immutable. */
final class Program {
    Calls calls();                       // targets(call, receiver) and callers(method): the one answer, for values, objects and reachability
    int[] dependencies(int method);      // the methods its interpretation may read: callees, writers of the fields it reads
    MethodCode code(int method);         // read from the JAR when asked for, not kept
}

/** What one method does, in its own terms. Immutable. */
record Interpretation(int method, List<Call> calls, Value returned, List<Store> stores) {}

/** One method's instructions over what's known so far; keeps nothing. */
final class Interpreter {
    Interpretation interpret(int method, Reads reads, Constants bound);   // bound: a caller's constants, or none
}

/** What is known of the program. Grows during a round, final between rounds. */
final class Facts {
    void require(IntSet methods);        // a round: these and all they depend on, until nothing changes
    Interpretation of(int method);
    Value field(int field);
    Contents contents(int object);       // what an object's fields, a map or an array hold, and the calls on it
    Value evaluate(int method, Constants bound);
}

/** The calls something came through, innermost first. Immutable, shared tails. */
final class CallChain { Call top(); CallChain leave(); }

final class MethodInputResolver { Answer of(Value value, CallChain at); }   // constants with the place each was chosen, or why not known
final class ObjectCallResolver { Answer of(int object, CallChain at); }    // the calls on an object, each with its chain
```

`Value` stays as it is (`AVal`): the [review](#what-a-value-says-about-its-possibilities-reviewed-2026-12-28) found it holds what's needed. `MethodInputResolver` takes in the walks up for parameters, receivers and an object's setup; `Uses`, following an object up and down.

**What lives how long**

| Lives for | What | Made | Changes |
| --- | --- | --- | --- |
| the run | `Program` | first, in parallel by JAR | never |
| the run | `Facts`: interpretations, fields, contents of objects | as rounds ask | grows within a round; final between |
| the run | an object's number: the site creating it | with the program | never |
| a round | the queue, who read what, class files being interpreted | at its start | dropped at its end, but the readers of what a later round may still ask |
| one interpretation | locals and stack | at its start | dropped; only the `Interpretation` leaves |
| a question | the walk of `MethodInputResolver` or `ObjectCallResolver`, what it visited | per argument or object | dropped; the `Answer` leaves |
| an artifact's scan | findings, objects and events | per artifact | dropped once stated as assets |
| the run | assets and occurrences | per artifact, merged last | never once made |

Today the queue, reads, question bits, names, parsed classes and indexes of every JAR live for the run.

**A run through it**

```java
Program program = Program.read(artifacts);
Facts facts = new Facts(program);
Set<Question> open = Detection.questions(program, specs);     // the methods calling specified APIs, and what is asked there
while (!open.isEmpty()) {
    facts.require(methodsNeededBy(open));                      // parallel by method
    open = answer(open, facts);                                // parallel by question; those meeting a method not interpreted yet stay open
}
```

A question stopping at a caller not interpreted yet is asked again from its start in the next round, which is cheap: following is 2% of the time.

**Held to the aims**

| | How |
| --- | --- |
| Plain | six parts, each a question, arrows one way; a run reads as four lines |
| Efficient | one read of the classes; numbers in place of names; class files not kept |
| Accurate, one interpretation (1) | a method has one result, whichever JAR asks |
| Objects as values (2) | the same `Calls`, `CallChain` and rounds for both, over the program |
| Nothing lost (4) | an `Answer` has what's known or why it isn't; a limit is a cause |
| New sources (5) | configuration would be another giver of facts for a field or a call's result |

A finding's own relations (3) are the finding's, not the value analysis's.

**What's asked of it next**

| Item | In this shape |
| --- | --- |
| P27, a name put together from what a caller passes | `MethodInputResolver` meets a value computed from parameters, and asks `evaluate` with the caller's constants |
| P6, objects into other JARs | nothing of its own: there's no JAR in `ObjectCallResolver` |
| P16, a getter that could be overridden | `Calls` says what may run, for the whole program |
| P4, lengths of arrays | in `Contents` |

**What isn't known**, and would decide against parts of it:

1. **How many rounds a run needs**: measured, [below](#measured-rounds-and-the-single-read).
2. **What the once-only read must record**, and its size as numbers: measured, below.
3. **Whether results stay the same.** Some of today's rules hold in one JAR only (which array may be changed by others, which getter is followed). Over the program each gives more, or less: every difference to be reviewed.
4. **Contention on one table** with 12 threads, where today each JAR has its own.
5. **Reading interpreted classes again** from the JAR, against keeping their bytes.
6. **Growth.** Some rules aren't of the kind that only grows, e.g. a helper evaluated for constants while there are few of them. Today such a reader is interpreted again and the last result counts. An engine applying whole results can replace a method's stores, but then a fact can shrink, and rounds must still end: the limit of interpretations per method stays.

**For later: JARs the application doesn't use.** A distribution ships JARs no reached code runs. They're to be covered, but as present, with a lower priority, rather than analyzed as eagerly as the rest. Rounds give this a place: the questions of reached methods first, the others after, or in less depth. Reachability is known before the first round, so nothing in the shape has to change. To be decided then: what "present" says in the CBOM, and how sure "not reached" has to be, as code that runs is still marked so in places (R2, R5 of the [roadmap](roadmap.md)).

**Alternatives considered**

- *The parts as sketched before, JARs kept as units*: `Workers`, `Published` and the second read stay, which is most of the engine's complexity and memory.
- *Interpreting the whole program at once*, without questions: no rounds, but 760,000 methods instead of 35,000.
- *Summaries only, bottom up*, each method once in the order of calls: simplest, but fields and recursion need the repetition, and names come down from callers.

**Status**: shape agreed 2026-12-29 (D20); the measurement of 1 and 2, which carry it, speaks for it. The way there is decided too, below.

##### Measured: rounds and the single read

Throwaway, 2026-12-29, 12 threads, single runs.

**Rounds**: today's engine, but a method not interpreted yet is noted, and all noted are interpreted at once, as one question. **The CBOMs are identical on all three applications.**

| | Jenkins | Keycloak | WildFly |
| --- | --- | --- | --- |
| Rounds of interpreting | 5 | 7 | 14 |
| Methods kept after the first, of all | 86% | 78% | 62% |
| Time interpreting in the first round, in all others | 2.1, 0.3 s | 6.2, 0.8 s | 5.0, 2.4 s |
| JARs with a question open after the first round, after the fifth | 13, 0 | 46, 4 | 81, 3 |
| Scan, today and in rounds | 4.1, 5.5 s | 11.6, 16.3 s | 13.2, 23.2 s |

- Waiting for a round's end costs little: later rounds are short, and there are few.
- The added time is the trial's own: it asks a JAR's questions all again when one is open, which takes 0.5 to 1.2 s for one JAR of WildFly's in each of its last rounds. Asking only the open questions again is needed, and not tried.
- In Keycloak's first round, 12 threads do the work of 4, as a JAR is interpreted by one thread at a time. Methods as units would lift that; not tried.

**The single read**: what the second read records, as numbers instead of names.

| | Jenkins | Keycloak | WildFly |
| --- | --- | --- | --- |
| Kept by the second read today | 468 MB | 1,212 MB | 1,640 MB |
| The same facts as numbers, with the names | 88 MB | 238 MB | 331 MB |
| of this, the names, some of which the call graph has already | 67 MB | 182 MB | 261 MB |
| Two reads apart, today | 1.4 s | 3.0 s | 3.2 s |
| Both opening the classes once | 1.1 s | 2.3 s | 2.6 s |

- That's with two walks over the instructions. One walk for both, and finding the calls of specified APIs without the walk of its own they take today, would save more; not tried.
- Class files aren't kept here: reading all of Keycloak's again takes 0.3 s, and 5% of the methods are needed.

##### The way there (decided 2026-12-29)

In place, in steps, each with the same CBOMs unless said, compared for time and memory:

1. **The single read** (built 2026-12-29). `Program` records what `JarModels` indexed, as numbers (`JarIndex`, `Names`), in the walk that reads the calls. A class file is read again when one of its methods is interpreted. Calls of specified APIs are found by testing each method called once instead of each call. The CBOMs are identical, and:

   | Before, after | Jenkins | Keycloak | WildFly |
   | --- | --- | --- | --- |
   | Highest live memory seen, sampled | 0.67, 0.36 GB | 3.21, 1.08 GB | 2.66, 1.39 GB |
   | Live memory once the program is read | 0.10, 0.19 GB | 0.26, 0.50 GB | 0.35, 0.67 GB |
   | Reading the program | 3.3, 3.6 s | 7.3, 7.8 s | 9.4, 10.0 s |
   | Scan | 4.5, 3.4 s | 11.5, 9.3 s | 13.0, 10.5 s |
   | Whole run | 13.8, 12.6 s | 30.3, 27.3 s | 32.2, 28.9 s |

   Times are the middle of three runs. The call graph keeps names of its own beside `Names`; one table for both is left for step 5.
2. **Rounds** (built 2026-12-29). Scans ask, all that's missing is interpreted, and what's open is asked again (`DemandCallIndex.ask`, `round`). A scan keeps the answer of each API call it has (`CryptoDetector.Detection`), so only the open ones are asked again, not the JAR's. Question bits are gone from `Workers` and `Worklist`: a round ends when no artifact has work left. While questions are asked nothing is interpreted, so all they read is final. The CBOMs are identical, and:

   | Before, after | Jenkins | Keycloak | WildFly |
   | --- | --- | --- | --- |
   | Rounds | 5 | 7 | 14 |
   | Whole run | 12.6, 12.1 s | 27.2, 27.6 s | 27.5, 29.4 s |
   | Highest live memory seen, sampled | 0.34, 0.33 GB | 1.07, 1.03 GB | 1.39, 1.30 GB |

   Times are the middle of three runs. At first WildFly took 8 s more: a finding is built for each caller passing values, and each time the values were followed up from all callers again, 0.8 s for one call in each of its last rounds. They're now found once for a call each time it's asked (`FindingBuilder.Values`). Most of the time is the first round's, where a JAR is still interpreted by one thread at a time: step 5.
3. **One answer to what a call may run**. The rules are in two places instead of eight (2026-12-29), each asker still following its own, with identical CBOMs: `Calls`, over the class table, for callers, objects and reachability, and `Callee`, what a call the interpreter meets runs. Where they differ is to be settled one by one. Reachability follows the JVM in all of these; examples are in `CommonCodeTest`, disabled until settled:

   | What a call runs | Reachability | Values and objects | Settled |
   | --- | --- | --- | --- |
   | A method that could be overridden, receiver not known (P16) | all instantiated subclasses' | on `this`, the only implementation in the program; on `this` and parameters, also by the class of the object callers pass; else `unknown`, but for getters of the JAR that read no field and call nothing | where a caller knows the object, or on `this`; else open |

   Settled: where the receiver's class is known, values and objects follow the method that class runs (D22, built 2026-12-29): a default method, the most specific one, and for a call through an interface only the implementation run, `CallSite.receiverTypes`. Not followed: a default method of the JAR for a class whose superclass is in another. In the CBOMs no reached use changes: keys of Bouncy Castle's key stores are no longer reported a second time where a helper creates them (12 occurrences on each application), and three HMAC keys derived from passwords are new on Keycloak and WildFly.

   Settled: where the object isn't known, what a getter's overrides return is all it may return only if no other class or lambda of the program runs another method, in any JAR (built 2026-12-30), `Calls.runOnly`. Before, one JAR's classes were taken for all, and the names given for known. A lambda's object has a class, too, `LambdaClass`, whose name says which method runs, so that it's followed as any other object. Not known of: proxies. The CBOMs of the three applications are the same: it concerns 5 getters there, none of an algorithm's name.

   Settled: a method is also called through an interface only a subclass of its class implements, the program's or the JDK's (D24, built 2026-12-29), `SubclassInterfaces`. The CBOMs of the three applications are the same.

   Settled: values and objects follow a method a class inherits as the JVM does (D21, built 2026-12-29), i.e. one that is static or final and called through a subclass, `super.m()`, and a setter or a helper called on a subclass, in any JAR. Jenkins' CBOM is the same; Keycloak's has 12 occurrences more, 6 reached, the curves `secp384r1` and `secp521r1` of generated keys; WildFly's 4 reached keys more, 12 occurrences for 2 `unknown`s in a JWT library, not reached, and 18 `unknown`s, not reached, gave way to the rows of the table looked up, which are reported there. Runs take 0.2 to 1.3 s longer, interpreting 2 to 11% more methods.
4. **Interpreting as a function**, its stores applied by the engine; `Operations` apart, after which P27 can be done.

   Before part 3, `MethodInterpreter` changed the analyzer's tables and `Heap` while it ran, and read them back:

   | What it writes | Where | Read back in the same interpretation |
   | --- | --- | --- |
   | Fields | `MethodEnv.putField`, `putStatic` | yes, a field stored and read in one method |
   | Array elements, and arrays leaving the method | `Heap.arrayStore`, `leave` | yes |
   | Map entries | `Heap.put` | yes |
   | What each call gives: callee, arguments, receiver, lookup, objects of another JAR | `Heap.callResult`, `receiverResult`, `lookup`, `externalObjects`, `externalResultTypes` | yes, all through: whose object is this? |
   | Sites creating objects and arrays | `Heap.allocation`, `arrayAllocation` | yes, but the code alone says it |
   | Reads of objects of unknown origin, counted | `Heap.read`, `onCall` | no |

   Reading has an effect too: it's recorded, and queues a method not interpreted yet. That stays, as the engine's own behind `Reads`.

   **Measured** (2026-12-30), throwaway: writes of a kind are held back until the interpretation ends. If a method read what it then changed, it's interpreted again, as already happens today.

   | Held back | CBOMs | Unit tests | Interpretations, the same methods again |
   | --- | --- | --- | --- |
   | Fields, arrays and maps | identical | pass | 3 to 4% more |
   | What calls give | 210 `unknown`s more on Keycloak and WildFly each, 124 in xmlsec's `JCEMapper` | 7 fail | 1% more |

   So stores can be applied afterwards: a read before that finds less, and the rest is added when the method is interpreted again. Looking at the method's own stores first would save that, if run time asks for it. What the method's own calls give must be seen while it's interpreted: without it an object is taken for any object, which stays, as facts only grow. That this is what happens in `JCEMapper` isn't traced. The parts below keep it visible, so they don't have these `unknown`s.

   In parts, each with the same CBOMs:

   1. **`Operations` apart** (built 2026-12-30): constants, arithmetic, conversions, comparisons, `String` methods and concatenation, over values only.
   2. **The interpreter's own parts apart** (built 2026-12-30): `Frame`, `MeetingPoints` (where the sides of branches meet) and `ElementQueue` are classes of their own. A `MethodInterpreter` is made for each interpretation and keeps what it needs as fields, in place of up to nine parameters passed along; its loop is `pass`, one instruction `step`.
   3. **Stores in the result** (built 2026-12-30): `Interpretation.stores`, for fields, arrays and maps, in the method's own terms, and `leaving`, the arrays leaving it. The analyzer applies them (`Analyzer.apply`) before the commit, and a method that read what it then changed is interpreted again. Of an instruction run several times, what it stored last counts, when its frame has all that reaches it. The CBOMs are identical and runs take as long as before. A field's store says which object it's into, for scopes; it isn't used yet when applied. 3 to 4% more interpretations, all repeats. Sites creating objects and arrays are still recorded meanwhile, with the calls.
      A field a class inherits had two names, that of the class it's accessed through and that of the class declaring it. It has the latter's since (2026-12-30), found once the program is read (`Fields`, `JarIndex.withFieldsDeclared`). 5 to 7% more run time on Keycloak and WildFly, as 11 to 12% more methods are interpreted: stores that weren't found now are. No reached use changed.
   4. **Calls in the result**, in two steps.
      1. **Kept by each interpretation** (built 2026-12-30): `Interpretation.origins`, by site, one immutable record of the object created there or of what the call returned (`Origin`). Seven tables of `Heap` and the copy they were compared with go. `Heap` has only what's published, and only the analyzer adds to it; `HeapView` follows objects as one method sees them, its own origins first, then the published ones. Once a method is interpreted its origins are published, those that differ from its previous interpretation's reported as changed, and then its stores applied. What's known of a call is added to what was known, as before, or interpreting wouldn't have to end. The CBOMs are identical, with as many interpretations and the same run time.
      2. **`this` says whose it is.** Built 2026-12-30, see [scopes](#scopes-what-a-call-gives-for-what-its-given-agreed-2026-12-30).

      Where a record is kept and what others see of it follows from its scope: [below](#scopes-what-a-call-gives-for-what-its-given-agreed-2026-12-30).
   5. **`Reads` in place of `MethodEnv`** (built 2026-12-30): interpreting only reads. `Heap` is tables only, `HeapView` follows objects over `Reads`, and what a map looked up by a parameter holds is worked out when asked for, not kept while interpreting. The count of reads of unknown origin is part of the result. A caller's constants are an argument, `Constants`, not a mode of what's read; interpreting with them uses its own origins and applies nothing, so `Heap.frozen` is gone. The CBOMs are identical, and runs take as long.

      Two things a reader may not expect: reading for the fixpoint still queues methods, behind `Reads`; and what a call gives is still added to what's published of it (`Origin.Call.after`), with a caller's constants, too. So its own origins hold what all callers give as well. Interpreting for the types a caller gives has to start from nothing instead.

   **Order**: parts 1 and 2 first, which change no behaviour. Then what P27 would fix was counted, about 3 reached `unknown`s in the three applications, perhaps 5, and jose4j tried in a scratch copy: its names get mixed for want of scopes. So parts 3 to 5 come next, as the foundation for scopes (2026-12-30), not only when step 5 starts.
5. **One table of facts**, methods as units (built 2027-01-01, one thread, [below](#one-table-of-facts-built-2027-01-01)): `Published`, `ExternalReturns`, `Workers` and the JARs' analyzers are gone.
6. **Following**: one `CallChain`, then `MethodInputResolver` and `ObjectCallResolver`.

**The rest in this order** (agreed 2026-12-31): the refactoring is finished before further improvements of what's followed, and the engine before what's built on it.

| | What | Done when |
| --- | --- | --- |
| A, done | The classes answering questions apart, [below](#one-way-dependencies-the-split-built-2026-12-31) | dependencies go one way, the CBOMs are the same |
| B, built with one thread | Step 5, [one table of facts](#one-table-of-facts-built-2027-01-01). Threads are left | there's one heap, nothing is exchanged between JARs, each kind of data has one lifetime; repeated runs with threads give the same CBOMs |
| C, done | Step 6 for values, with objects in [`MethodInput`](#what-a-method-is-given-methodinput-agreed-2026-12-31). The two errors of its trial are understood, and right in the [throwaway version](#what-a-method-is-given-methodinput-agreed-2026-12-31) | one walk up the callers for objects, and one for constants; `GivenObjects`, `CallerWalk` and `Evaluation` are gone. `boolean`s and keys of tables callers pass are followed, too. Giving a method both together goes with D |
| D, done | Step 6 for objects: what's called on them, and where they go. Built 2027-01-01: [one walk up the callers](#one-class-for-both-walks-tried-2027-01-01) for constants and objects, `MethodInputResolver`, given to a method together. And [objects followed like values](#objects-through-overridden-methods-and-into-all-jars-2027-01-01) | one `CallChain` in place of four types, no rule about dispatch or JARs for objects alone |

C is built in this order: what a method stores applied to its callers only as it grows, [limits](#limits-agreed-2027-01-01) with their reporting, then the one walk.

B and C are each to leave less code than they found. Blocks (P31, P39) come after D.

Not taken: a new analysis beside the old one until they agree, which is two to maintain, with nothing gained before the end. Steps 1 and 2 are backed by the trial. 5 is the largest and least known, and comes when 1 to 4 have made what it replaces smaller.

##### One-way dependencies: the split (built 2026-12-31)

Ten classes of `bytecode`, 3,372 of its 7,678 lines of code, depended on each other in a circle: `Analyzer`, `CallResolver`, `Callers`, `DemandCallIndex`, `Evaluation`, `Flow`, `GivenValues`, `ObjectCalls`, `StoresAtCalls`, `Workers`. Three things closed it:

- **Types were nested in the class that makes them.** Whoever named a method's result depended on `Analyzer`, whoever named a call site on `Callers`.
- **`DemandCallIndex` was both what's asked and what answers.** `Evaluation` and `GivenValues` were made by it and asked it for facts.
- **`Callers.Call` carried an `Analyzer` and an `ObjectCalls`**, so finding the calls to a method needed what follows objects.

```mermaid
flowchart TB
  index["<b>DemandCallIndex</b><br/>puts the parts together, answers detection"]
  subgraph following [Following: per question]
    callers["Callers"]
    given["GivenValues"]
    inputs["MethodInputResolver<br/>two instances"]
    flow["Flow"]
    objects["ObjectCalls"]
    resolver["CallResolver<br/>the questions, an interface"]
  end
  rounds["<b>Rounds</b><br/>interprets until nothing is missing"]
  facts["<b>Facts</b><br/>what's known, as of the last round"]
  subgraph engine [Engine: one table for the program]
    apart["<b>FieldsApart</b><br/>fields told apart by object"]
    kept["<b>KeptResults</b><br/>final results, and what's missing"]
  end
  analyzer["<b>Analyzer</b>, with StoresAtCalls, ProgramHeap"]
  index --> rounds & callers & given & inputs
  callers --> objects
  given --> inputs
  inputs --> callers & objects & facts
  objects --> resolver
  flow --> resolver
  rounds --> analyzer & apart & kept
  facts --> analyzer & apart & kept
  apart --> kept & analyzer
```

| New | Holds, from where | Lives for | Changes |
| --- | --- | --- | --- |
| `KeptResults` | results handed out, methods missing, whether the question a thread asks is open; from `DemandCallIndex` | the run | results only added, between rounds; missing emptied by each round |
| `FieldsApart` | the six sets on which fields are read, decided and told apart; from `DemandCallIndex` | the run | between rounds, but for what's read |
| `Analyzer` | one for the program: the queue, the heap, what each method's latest result says | the run | within a round |
| `Facts` | the calls reaching a method, a call's inputs, a method's calls with an input, what an object is given; from `DemandCallIndex` and `Callers.reaching` | the run | never within a question |
| `Rounds` | `round`, `tellApart`, `fillHeap`, `keep`; from `DemandCallIndex` | the run | |
| `MethodInputResolver` | what callers give a method: constants, with where they're chosen, and objects; in place of `CallerWalk` and `Evaluation` (step C), and of a walk of its own for objects (step D) | a round | |
| `MethodResult`; `Site`, `Hit`, `CallChain`, `Call` and the like, `Gap` | from `Analyzer`, `Callers` and `Flow`, types of their own | | never |

- **`Call` says its artifact only**; whoever needs the analysis asks `Facts`, or `CallResolver.inCaller`.
- **`ObjectCalls` keeps nothing**: it asks for the one call at a site (`CallResolver.callAt`), where a copy of each artifact's methods, indexed, was kept for it.
- **`ObjectCalls` and `Callers` still ask each other**, as an object's field may be a caller's value and the other way round. That's in the matter. They do so through `CallResolver`, which knows neither.
- **A test keeps the direction**, `DependencyDirectionTest`: it reads the package's class files, and fails on a circle or if what's known depends on what follows it. Two small groups stay together: `Site`, `Arg`, `Gap`, `Hit` and `Lookup`, and `Frame` with `MeetingPoints`. Packages for the layers come after B, as much of what they'd have to make public goes there.

The CBOMs of the three applications are the same, and runs take as long. `DemandCallIndex` has 314 lines, from 1,113.

##### One table of facts (built 2027-01-01)

One `Analyzer` over an index of all JARs. A JAR says nothing about how a program runs, so no rule about following values depends on one. It matters for two things: where a use is reported, and which copy of a class is loaded.

**The rules**

1. **Only what's read is interpreted, in any JAR**: a method is when it's asked for, or when a method being interpreted reads its result or a field it stores into. Nothing is interpreted ahead.
2. **What's known is what the methods' latest results say.** What a method stores and returns is kept by method, a result replaces the one before, and a field holds what all its writers say now. Only a method interpreted more than 12 times keeps what it said before as well, so that it ends.
3. **Wait, don't guess**: what isn't known yet is `AVal.PENDING`, and so is what's computed from it, or a field read on it.
4. **Nothing is put into an immutable map**, e.g. `Collections.EMPTY_MAP` (`map-contracts.yaml`), nor into one only compared. Without this, Bouncy Castle's reading `EMPTY_MAP` brings in Eclipse's compiler: 160 s on WildFly in place of 50.
5. **A value lost is reported where it's lost**, in whichever JAR that is.
6. **Each JAR's copy of a class has its own uses.** It's interpreted once, but following objects tells calls apart by identity, so `Facts` gives each JAR calls of its own.

2 and 3 make the result the same in any order of interpreting. 3 alone doesn't: reasons still differ, and Camellia's key wraps are missed on WildFly. The trial gave the same CBOMs in 7 orders on Jenkins and 10 each on Keycloak and WildFly; `WholeProgramTest` shuffles a small program.

| `main` → now, two runs of each | Jenkins | Keycloak | WildFly |
|---|---|---|---|
| Methods interpreted | 18,892 → 7,040 | 50,839 → 21,253 | 69,663 → 30,396 |
| Run, seconds, 12 threads → one | 14.1, 14.5 → 14.1, 14.6 | 38.4, 38.6 → 40.6, 40.6 | 39.7, 40.0 → 42.0, 42.1 |
| Most memory in use after a collection, MB | 672, 676 → 615, 643 | 2,097, 2,152 → 1,826, 1,884 | 2,435, 2,729 → 2,079, 2,381 |

**Left**

- **Threads.** In the trial 4 took a quarter to a third off detecting and 12 no more, as they waited for the lock to apply results. 5 of 11 runs with threads gave another CBOM, before rules 2 and 3.
- **A method's every read is followed**, also of values that never get to what's asked about.

##### Scopes: what a call gives, for what it's given (agreed 2026-12-30)

**The rule**: what a call gives is what the method gives for the input of that call: its receiver and its arguments, each object with its class and state. Two calls with different inputs don't see each other's.

That's how it is at run time, where each call has a frame of its own and the heap is shared. Interpreting a method again for each input gives it directly, and costs too much to do always. So it's the definition, and what's built computes the same for less:

1. **Interpret once, fill in per call.** The result is said in the method's own terms, "parameter 0", "the name of my `this`", and each call puts in what it passes.
2. **Interpret again with the input** where the input decides something, so that filling in isn't enough.
3. **Check one with the other**: tests interpret small programs for each input, always, and expect the same answers, as `CallIndex`, which interprets everything, is the reference for `DemandCallIndex`.

| What the method does with its input | Example | Filled in |
| --- | --- | --- |
| Passes it on, stores it, returns it, makes an object with it | `new SimpleAeadCipher(alg, 16)` | enough |
| Calls a method on it, and its class decides which runs | `conf.getAlgorithm()` | interpreted again |
| Branches on it | `strong ? "SHA-512" : "MD5"` | interpreted again, or both names come out |
| Computes with it | `"SHA-" + bits` | interpreted again, or the operation is kept, to finish at the call (P27) |

A case missed gives more alternatives than there are, or an `unknown`. That isn't harmless: a name that belongs to another object is a wrong entry in the CBOM. So where it isn't sure that filling in is enough, the method is interpreted again, and filling in is extended where the check shows the same answers.

**A reference says whose it is.** A parameter carries its method today, `StoredParam(method, index)`. `this` does where a value leaves its method: inside, `AVal.RECEIVER` is the `this` of the method being read; passed on or stored into another object, it becomes `AVal.ThisOf(method)`. Where the object itself isn't known, the method still tells its class: of the calls storing the field, those that can't be on an object of that class are left out (`CallerWalk.mayBeOn`, `Calls.mayBeBoth`). So siblings are kept apart; two objects of one class aren't, which takes a result per call.

**Local or global.** Two questions decide where what's known is kept:

- *Does what the invoked method gives depend on what it's given?* If not, it's worked out once, for all: global. If so, it belongs to the call passing the input.
- *Does the object leave the method?* If not, it's local. Returned, it's in the caller's scope. Stored, it's in the scope of what holds it: local with a local holder, global in a static field. Passed to code that isn't seen, it's global.

A lookup goes from the method's own scope to what its caller passed, then to the global one. Only what others can see is published.

**Where it ends**, for both ways of computing it:

- Global means merged: what callers put into one registry can't be told apart when read from it. The objects the program creates of the classes that have the method are then the inputs, as alternatives of one finding.
- Too many inputs, or a recursion: one merged result, and the cause says so.
- An object never seen created has no state to give.

**The gaps** it closes are on the [roadmap](roadmap.md), each with a disabled test: constants stored into any object's field (P31), one object for all callers of a helper (P34), and names computed from what's passed (P27).

**Worked example: jose4j.** The factory creates each algorithm and puts it into a map; a name in a token picks one. All algorithms share one field, setter and getter for their name:

```java
class HmacSha256 extends HmacUsingShaAlgorithm { HmacSha256() { super("HS256", "HmacSHA256", 256); } }

Mac getMacInstance(Key key, ...) { return MacUtil.getInitializedMac(getJavaAlgorithm(), key, ...); }   // 1

AesGcmKeyEncryptionAlgorithm(...) { cipher = new SimpleAeadCipher(getJavaAlgorithm(), 16); }           // 2

static Cipher getCipher(String name, ...) { return Cipher.getInstance(name); }                         // 3
```

1. **On `this`, from a registry.** No caller knows which algorithm it is, so the inputs are the objects created of the classes that have `getMacInstance`: `HmacSHA256`, `HmacSHA384` and `HmacSHA512`, not `AESWrap`.
2. **`this` going into another object.** The name read in `SimpleAeadCipher` is that of the `this` of the constructor of `AesGcmKeyEncryptionAlgorithm`. As a bare `this` it became any object, and `Cipher` got the name of every algorithm.
3. **An object made in a helper.** The `Cipher` is made in one place for all callers. Which name it has, and so which algorithm an initialization vector is for, is known only for each call of `getCipher`.

**Calls on `this`** (built 2026-12-30) are followed where only one implementation exists in the program, in any JAR: `Calls.only`, asked by `Callee` and for what's interpreted (`JarModels.onlyOnThis`).

- Most of jose4j's reached `unknown`s on WildFly get names, each algorithm its own only.
- 3 isn't done. An initialization vector given to the shared `Cipher` would be said to be for every caller's algorithm, `RSA` too. It's said to be for an unknown one instead (`Finding.shared`), until a result is kept per call (P34).
- Not for a class that's an interface: a lambda may implement it.
- Not limited to `this`, following the one implementation doubled the reached entries on Keycloak and WildFly in a trial, mostly by names of other objects: knowing the method without the object isn't enough.

**How much is local**, measured: calls to methods that are followed and return an object, strings apart.

| | Jenkins | Keycloak | WildFly |
| --- | --- | --- | --- |
| Calls | 7,202 | 17,002 | 24,814 |
| The result doesn't depend on the input: global | 29% | 27% | 25% |
| It does, and is stored in a field or an array | 28% | 17% | 17% |
| It does, and isn't stored by the method: at most these are local | 43% | 55% | 58% |

`this` counts as input. The last row is an upper bound, as a method the object is passed to may store it. The second may be too high, as an object stored in a local holder is local.

**Not known**: the time either way takes; whether 2 and 3 are all that's needed in WildFly; how often a method has to be interpreted again, which decides what filling in saves.

##### What a method is given: `MethodInput` (agreed 2026-12-31)

**The mechanisms today.** What is asked for an argument of a crypto call depends on what its method knows of it. Counted are the arguments for which each finds or changes something, reached or not:

| The argument is | Example | Answered by | Jenkins, Keycloak, WildFly |
| --- | --- | --- | --- |
| known in the method | `getInstance("MD5")` | its interpretation | 154, 944, 1,017 |
| a parameter | `getInstance(name)` | `MethodInputResolver`, up the callers | 53, 105, 141 |
| chosen by a parameter | `strong ? "SHA-512" : "MD5"` | the same walk, then the method interpreted with the caller's constants (`Constants`) | 7, 29, 58 |
| a field of a known object | `conf.alg` | the heap (`ProgramHeap.given`) | 0, 25, 30 |
| a field of `this` | `this.alg` | `MethodInputResolver` since 2027-01-01, before that a walk of its own | 12, 48, 67 |
| a field of an object that isn't known | one from a registry | whatever any caller stored, by class (`StoredParam`, `ThisOf`) | 6, 21, 39 |
| decided by an object's class | `n.alg()`, overridden | `MethodInputResolver`, too, and the method interpreted with the objects (`GivenValues`, `MethodInput`) | 0, 1, 7 |

The three walks ask the same: what does each caller give the method? Each carries a part of the answer only, constants, objects or classes, so what one finds can't be used with what another does.

**The model** follows how the JVM runs a call. A call gives its method `this` and the arguments, its `MethodInput`:

```java
void app()                        { Conf c = new Conf("SHA-256"); run(c, true); }
void run(Conf c, boolean strong)  { if (strong) digest(c.alg); }
void digest(String name)          { MessageDigest.getInstance(name); }
```

```
app       ()
run       (c = object 1, strong = true)         object 1 on the heap: {alg: SHA-256}
digest    (name = SHA-256, chosen in app)
```

| | |
| --- | --- |
| `MethodInput` | what a method is given: `this` and the arguments that matter |
| `Frame` | its variables and stack while it's interpreted, as the JVM specification has it |
| `Interpretation` | what comes out: what it returns, stores and calls |
| the heap | what objects hold |

1. **What the code reads is what's read**: a variable, a parameter, a field of an object, a static field. There's no search from the inside out: a method doesn't see its caller's variables, and a parameter is what the call passes.
2. **The class of the object decides which method runs.**
3. **A lambda has the values it captured**, as the object it is at run time has: they're given to its method before the arguments.

Where it has to differ from a run, it's as all runs are looked at together:

- **Several values**: a method has an input for each different thing its calls give it. Calls giving the same share one, so there are as many as different inputs, not as ways to the method.
- **What isn't known.** In place of an object that isn't, any the program creates of a class that runs the method stands, each with its own fields; for one the JDK or reflection creates, what is passed to its class's constructor. The answer then says that it's open. An object that may be another one, too, adds what that one holds; leaving this out has lost real names twice.
- **Order**: at run time the last store counts. Here all do, but where a block says more: `n` is a `Sha` within `if (n instanceof Sha)` (P39), and a store replaces an earlier one into the same field (P31), if it's one known object and nothing between can have changed it, as a loop or another method may.

**An input is a view, not a store.** It refers to values that are kept anyway: the arguments of a call in its caller's interpretation, objects by the site creating them. What an object holds stays in the heap, as it outlives the call. An input lives as long as the question asked:

- only what the question depends on is in it: the parameters a value comes from or is selected by, and an object only where its class or its fields decide;
- what's only passed through is filled in; the method is interpreted again only where what's given decides something;
- it must cost no more time or memory than the walks it replaces.

**Steps**, each keeping the three CBOMs the same or better, with time and memory measured:

1. Parameters, and choices made by them, names put together from them (P27) among these. Built 2027-01-01: `ConstantInputResolver`, now `MethodInputResolver`, is the one walk up the callers for constants. A choice by a `boolean` is still reported where it's made, not at the caller.
2. Objects. Built 2027-01-01 for who gives them: `MethodInputResolver` is the one walk up the callers for the objects a method is given, `this` and arguments, for choices by an object's class (`GivenValues`) and for fields of `this` (in place of `Callers.onReceiver`), without a limit on the calls up:
   - a method's inputs are found once for all questions of a round, and only what's new of a caller's is passed on, so that calls in a circle end;
   - a method nothing calls gives no object (D27), but what it chooses itself beside that stays;
   - asked for all objects of `this`, it stops at the first that isn't known, as nothing found further up changes the answer. Without that, WildFly took 73 s detecting instead of 20;
   - for fields, an object keeps which call of a factory returned it, and whether it's a row looked up.

   `MethodInput` has both constants and objects, and a method is interpreted with one (built 2027-01-01, `GivenObjects` is gone). `MethodInputResolver` gives both together since step D.

   **Left**: giving both at once; `StoredParam` and `ThisOf` where they stand for objects that aren't known; the program's own objects standing in for one that isn't known (P48), with the trial's limit of 16 classes to be looked at. It bears on P1, P5, P16 and P41.
3. Blocks (P31, P39), within one method.

**Measured with a throwaway version (2027-01-01)**, on the one table of facts, without a limit on calls up, callers or inputs. It answers the questions beside today's mechanisms, reached or not, one run each.

| | Jenkins | Keycloak | WildFly |
| --- | --- | --- | --- |
| Arguments asked | 589 | 1,828 | 2,212 |
| Same values at the same places, or none in both | 583 | 1,793 | 2,149 |
| Same values, other places | 1 | 17 | 31 |
| Values only this way | 5 | 15 | 28 |
| More values than today | 0 | 0 | 0 |
| Fewer values than today, or none | 0 | 3 | 4 |
| Arguments with more than 16 inputs; most inputs | 2; 50 | 7; 63 | 10; 63 |
| Methods interpreted, today; with this beside it | 7,040; 13,729 | 21,253; 27,220 | 30,396; 36,119 |
| Detecting, s, today | 4.5 | 18.0 | 21.1 |
| with this beside it, answers kept for a round | 30.2 | 26.5 | 33.2 |
| the same, each question waiting once any does | 49.6 | 38.7 | 58.1 |

The first of the last two rows gives some answers too early, the second only right ones, but waits more than needed: what waits is to be noted per input, which should come out between them.

**What the two errors were**, and the rules that put them right:

- **An input with an object that isn't known was taken for one giving nothing.** One caller passes WebAuthn's `createSignature` an algorithm read elsewhere, and its getter then gave nothing. The model says it already: any object the program creates stands in. P48 is the same.
- **`this` was followed to the direct callers only**, so `XMLCipher`, whose methods call each other on `this`, had an object that isn't known, and every object's mode. It's followed as far as it's passed on, without a limit on calls.
- **A method nothing calls gives no object.** `XMLCipher` has such overloads. What a constructor nothing calls chooses itself stays, as present: `HmacSHA1` in `TimeBasedOTP`.
- **"Any the program creates" can be too many to say anything**: about 400 object identifiers for a Bouncy Castle helper. Beyond the limit on a value's constants it's unknown; what known callers give stays.

**Only what's new is passed on.** Without this the walk seemed to need limits; it was doing the same work again:

- `StoresAtCalls.settle`, in the main code, applies all a method stores to all its callers again when one entry is added. Applying what was added took the rounds on Jenkins from 32.6 to 9.2 s with the walk beside it. Alone, the three CBOMs are the same and so are the times.
- An input is told apart by class, and the objects of it added later are followed alone. Before, a method was interpreted again with all of them for each one more.
- Within a round, questions share what's found.

**No limit by the number of callers.** Not following objects through a method more than 16 others call was tried and dropped. It made Jenkins fast and changed nothing in the three CBOMs, but it hits ordinary code: a helper `hash(Alg a, byte[] d)` with 17 callers all passing the same `Alg` would be said to use any `Alg` of the program. A limit on the different objects a method is given, at 64, 32 and 16, didn't help. If one turns out to be needed, it's on the work for one question, the answer says that it's open, and examples of ordinary code stand on the right side of it.

**Values today has and this hasn't** are wrong today as far as checked: `DOMSignatureMethod.getSignature` with the P1363 names, as xmlsec's P1363 classes override it and don't call it (checked in 4.0.4); `-1` in `JceCRMFEncryptorBuilder`, which never reaches the call; and modes 2 and 4 for `XMLCipher.encryptData` on WildFly, set on objects made for decrypting (by its callers, not traced further).

**Open**:

- **Time.** Today's walks still run beside it, so what it costs in their place isn't known. Jenkins is the worst: Jetty's `start()` and `addBean()` lead to most of its server, for no answer that differs. More than 10% on Keycloak is agreed before merging.
- **Other places.** Most are values chosen by something a caller passes: today they're at the choice, here at the caller. The location rule is to decide, case by case, before the CBOMs move.
- **Limits left in it**: in place of an object that isn't known, at most 16 classes stand in, beyond which it's unknown, and a value has at most 32 constants, as today. The 16 is to be looked at with ordinary code, too: an interface with 17 implementations isn't rare.
- **Memory** isn't measured.

**Constants (built 2027-01-01).** `ConstantInputResolver` is one walk for the constants a method is given, shared for a round as `MethodInputResolver` is for objects, in place of `CallerWalk` and `Evaluation`. Each input goes with where its constants are chosen; objects are followed as before, so a method isn't given both together yet.

- **Time and memory are the same** on the three applications; the walk takes 54 to 390 ms of a run.
- **No new limit.** `inputs-per-caller` counts what one caller's choice leads to, not a method's inputs: a helper may have any number of callers, each choosing another name.
- **A name made again from itself isn't known**, where a method calls itself with a longer one each time, as how often isn't; what it's given first and makes of that once is. One that stays the same is known.
- **Nothing known is lost**: each name is still found somewhere. Entries gone, and new: Jenkins 6 and 6, Keycloak 78 and 128, WildFly 200 and 318; reached: 0 and 0, 58 and 39, 41 and 32.
- **Wrong names go**: Elytron's `SCRAM-SHA-1` mechanism is said to use SHA-1 only, and not every SHA its siblings use, 24 reached entries on Keycloak and on WildFly.
- **Most others move from where a method chooses by what it's given to the caller deciding it.** Where the caller passes something known at run time only, its names are said there, open, in place of one `unknown`.
- **What the JDK may call is given what isn't known, too**, or an `unknown` in a method with callers of its own is lost (`BcFKSKeyStoreSpi`).

**Places (D31, agreed 2027-01-01).** A caller that passes a constant it chose by what it's given itself is no place, its caller is: by the location rule only the one deciding is. Where several values decide, as for a name put together from parts chosen in two places, it's the outermost caller choosing one of them, where the whole name is settled: a place on the way down from another is none. Where neither is a caller of the other, both are.

**Constants and objects together, tried (2027-01-01)** in a scratch copy, by four examples of ordinary code and on the three applications:

| | Examples | Jenkins, Keycloak and WildFly |
| --- | --- | --- |
| Which constant goes with which object (P54) | wrong names without it | no name changes: each call whose name a constant decides was interpreted with every object its callers give, and none gave another name for another object |
| `boolean`s as constants | followed | 74, 74 and 98 entries move to the caller deciding, none reached; same time |
| The row a caller's key picks | not followed | 2 of 14 such calls on Keycloak and 11 of 31 on WildFly have callers with known keys |
| A name an object gives, passed to a helper (P53) | right with the objects callers give used for every call's arguments | that takes 38 s of detecting instead of 18 on Keycloak, 65 instead of 20 on WildFly, and about 200 `unknown`s more on each |

So giving both together isn't what's missing most. `boolean`s and keys callers pass complete C, as both are about constants and need no walk of their own; P53 and P54 go with D, one walk for objects and constants.

**A row a caller's key picks** is reported at the caller passing the key, as chosen there (`CallResolver.selectRows`). Callers whose keys aren't known have a finding of their own, with every row as an alternative and what they do with it: a caller decrypting with any row isn't part of what the one encrypting with a known row does. What's unknown about the rows, e.g. one read from a file, is said of that finding.

##### One walk for objects and constants, tried (2027-01-01)

P53 in a scratch copy: where `ConstantInputResolver` reaches an argument, it's valued for the objects callers give the calling method, as a crypto call's own arguments are. Why that was slow when first tried, by cause:

| Cause | Effect | What to do |
| --- | --- | --- |
| Every argument of every call was valued | twice the time | only those a question reaches, once each |
| An object some caller doesn't know gave what any of its class holds, e.g. `new ASN1ObjectIdentifier(oid.getId())`, which every copy passed on | 198 `unknown`s on Keycloak, and most of the time | what relies on an object that isn't known isn't taken: the value stays as it was |
| A call was another `Site` each time its arguments were valued, and places are told apart by it | inputs of methods calling each other never ended, on WildFly | one `Site` for a call. `ConstantInputResolver` makes them anew already where constants decide; none of ten examples made it go on forever |
| Values nothing is known of were asked about, too: which objects a method is given takes its callers interpreted | 32,900 methods instead of 22,300 on Keycloak, 6 s, for no name; 14 `unknown`s more | see below |

Detecting, in seconds, and what changes:

| | Jenkins | Keycloak | WildFly |
| --- | --- | --- | --- |
| Before | 4.3 | 18.3 | 19.9 |
| Asked where there may be names of other objects | 4.3-4.4 | 18.6-18.7 | 20.0-21.0 |
| Entries gone, new | 1, 0 | 7, 0 | 1, 0 |
| Asked where nothing is known, too | 4.4-4.7 | 25.0 | 25.4-25.7 |
| Entries gone, new | 1, 0 | 8, 14 | 14, 47 |

Agreed: asked only where there may be names of other objects. What nothing is known of stays `unknown`, so nothing is hidden. Both make the examples of P53 right. Which constant goes with which object (P54) takes the inputs of both from one walk.

Built like that, in `ConstantInputResolver.forObjects` and `one`. With it, whether an argument is a name given, one put together from it, an object's, or a constant is followed where a caller decides it, too, `own ? name : "MD5"`, `name != null ? name : "SHA-256"`: `MeetingPoints` keeps what selects a value for these as for two constants. `null` given is no name: what's used in its place is listed at the caller passing it, and isn't said to be open. Only parameters deciding the argument asked about are followed to the callers, the others take up no limit (`CommonCodeTest.parametersDecidingTheName`, `LimitsTest.inputsOfParametersDecidingTheName`).

##### One class for both walks, tried (2027-01-01)

`MethodInputResolver` goes up the callers for objects and `ConstantInputResolver` for constants, each with its own way to find calls, queue methods and wait for what isn't interpreted yet. In a scratch copy the latter's inputs carry objects, too, each told apart by its class as a constant is by its value, and a method is interpreted with both:

| Tried | Entries on Jenkins, Keycloak and WildFly | Detecting |
| --- | --- | --- |
| Names callers' constants select, with the objects given beside them: P54's example is right | the same | see below |
| With it, the objects an argument is valued for (`GivenValues`), and those `this` may be, from the same class: nothing else needs `MethodInputResolver` | the same | Keycloak 18.7-19.1 s, before 18.4-19.4; WildFly 22.1-22.3 s, before 21.5-22.3; Jenkins 4.4 s, before 4.5 |
| What a call passes on worked out per input with objects, in place of valuing it once for all of them (`forObjects`) | names move or go, 19 reached ones on Keycloak, e.g. from the factories choosing them | Keycloak 23 s |

The last isn't to be taken: an object's field read with the object given is a constant, which no longer says where it was chosen. What else has to hold:

- Questions about objects asked while constants are followed need an instance of their own. With one for both, the walk ran again inside itself and kept older inputs over newer ones: 74 entries were lost on WildFly, 6 of them reached.
- A call passing nothing but `this` or objects is one of a method's calls, too; `Site.of` leaves it out.
- A method nothing calls gives no object, which isn't one that's unknown.
- `inputs-per-method` has to hold for each method on the way, as it does in `MethodInputResolver`. In the trial it's applied only to the method asked about, so the classes given for several parameters may multiply without bound in a program with many implementations. 35 entries on WildFly don't mention the limit for that reason only.
- 10 reached entries of Keycloak's SAML encryption say that they may be others (`open-values`) where they didn't, not traced.

It takes about 100 lines less than the two classes.

**Built (2027-01-01).** `MethodInputResolver` is the one walk up the callers, in place of both classes. The CBOMs of Jenkins, Keycloak and WildFly are the same as before in every detail. Other than in the trial:

- An input is its constants, each with where it's chosen, and a `MethodInput` with the objects, kept apart. So each has its own limit, and a parameter may be asked about for both.
- `inputs-per-method` holds for each method on the way. Beyond it, objects given with the same constants are one input; those given with other constants stay apart.
- An object a method passes on that the JDK may call isn't known, also if nothing in the program calls that method. The trial took it for none, which would have left names out.
- The 10 entries of SAML encryption: where only the objects a caller gives are known, not the constants, they leave names out, and whether it may be another name stays as it was.

There are two instances a round: one follows constants, and asks what objects hold, which the other answers.

##### Following objects, reviewed (2027-01-01)

What's left of step D, held to the [aims and guarantees](#how-to-read-and-use-this). Values come up the callers by one walk now. What's done with a crypto object, `init` on a cipher, is found by another, `CryptoCallIndex`, which has its own answer to most of what the value analysis answers:

| Question | For values | For crypto objects |
| --- | --- | --- |
| Which methods may a call run? | `Calls`: overrides, lambdas, default methods, by the classes of the objects given | then: the one method the call names, or that the class of its receiver runs where that's known; now `Calls`, too |
| Which calls run a method? | `Facts.callsReaching` | the same, but within the JAR only those whose `target` it is |
| In which JARs? | all | down into methods of the JAR detected on only, and there only those its values depend on; up into all |
| What's a method? | its key and artifact, `Call` has both | the same |
| By which calls did it come? | `CallChain`; `AVal.Alloc.via` has one level more | `CallChain` |
| What's kept in a field? | `ProgramHeap`, by object | not followed but where a getter's caller is given what a setter stored |

So two of the guarantees didn't hold: objects weren't followed like values, whatever the packaging or dispatch, and it was lost silently. Of ten ordinary ways to use a cipher, seven lost that it encrypts, and nothing said so: through an interface or a lambda the caller is given, an overridden method, a factory given or overridden ([done since](#objects-through-overridden-methods-and-into-all-jars-2027-01-01)), a field of `this`, a getter (P23). Another JAR's helper was P6. How often it happens where it matters isn't known: counted are the calls at which a followed object isn't followed on, in the roadmap.

**What it should be**

- **One type for the way through the calls**, `CallChain`, of `Call`s: the innermost call first, with shared tails. Built 2027-01-01 in place of `Route`, a list in `MethodInputResolver` and the conversions between them; no CBOM changed. Its name is the one chosen on 2026-12-06 over `Path`, which is also `java.nio.file`'s. A `Call` says its caller and artifact, so `JarMethods`' numbers and the maps back from a call can go with the next step.
- **`ObjectCallResolver`**, built 2027-01-01: which calls are made on an object, and which objects a value may be, each with its `CallChain`. It belongs to the engine, beside `MethodInputResolver`, and knows no specs: detection tells it which calls it knows, whether they create an object and whether they return the one they're called on, and matches what it gives with the specs, which is all that's left of `CryptoCallIndex`. `MethodSource`, `JarMethods`, `MethodSummary` and the numbers for methods are gone; a method is its interpretation, a caller a `Call`. Not named `Uses`, as a use is what a CBOM's occurrence is; `ObjectCalls`, which finds what an object's fields are given, is `ObjectFieldResolver` now.
- **An object in a field** is what the heap says of that field. That's P23, built on `ObjectCallResolver` after it, not part of it.

**What could go wrong**

- Chains have no limit today, which works as each call has one target. With several, they multiply. A limit would be a setting, said where it's reached (D30).
- An object passed to an interface's method with many implementations would get what any of them does, `encrypt` and `decrypt`. The classes of the object given have to decide, as for values, and where they aren't known it has to say so.
- More methods are interpreted: those an object is passed to, in any JAR.

**Order** (agreed 2027-01-01): `CallChain` first, which changes no CBOM; then `ObjectCallResolver` with today's answers in place of `CryptoCallIndex`' walk, no change either; then dispatch and all JARs, tried in a scratch copy before, as its cost isn't known.

##### Objects through overridden methods and into all JARs (2027-01-01)

`ObjectCallResolver` asks the engine one question, `CallResolver.targets`: which methods a call may run, in any JAR, with their interpretations. It has no rule of its own about dispatch or JARs any more, so overridden methods, lambdas, factories and helpers in other JARs no longer lose what's done with an object. Four rules keep it right and fast:

- **What a method does with an object is found once per question**, whatever the calls it came by; who it's returned to depends on these. Followed anew for each way in, Bouncy Castle alone didn't end.
- **But for what's passed along with the object**: `init(cipher, mode, key)` called to encrypt and to decrypt is both. Where a method leads to a known call that takes one of its parameters, it's visited again for each other chain, after all first visits, so that these don't take their places under the limit. Without it, Keycloak's RSA key encryption only decrypted, as if that were certain.
- **The classes of the objects callers give decide** which method runs, as for values, also which factory made the object. That's asked only for calls on the way to something found: asked for every call, it took WildFly 101 s of detecting instead of 24.
- **An object can escape**: Spring's `FactoryBean.getObject()` returns a `SecureRandom` as an `Object`, which is then any bean or attribute in Spring and Jetty, 33,000 parameters on Jenkins with nothing found, 199 s instead of 14. So one object is followed through 500 objects and parameters of methods at most, the setting `places-per-object`, nearest first, and its occurrences say so if that's reached. Calls were found within 141 places on Keycloak and WildFly. Ordinary code it hits: a helper making a cipher for more than about 500 callers.

| Against `main` before | Jenkins | Keycloak | WildFly |
| --- | --- | --- | --- |
| Reached uses saying more of what they do | 0 | 3 | 63 |
| Others saying more | 3 | 63 | 178 |
| Places whose `unknown` has names now | 0 | 4 | 5 |
| Names gone, other than `unknown` | 0 | 0 | 0 |
| Occurrences the limit marks, reached | 1, 0 | 0 | 45, 3 |
| Whole run, s | 14 to 17 | 41.6 to 43 | 44 to 46.5 |

The reached ones were checked in Keycloak's source and the JARs' bytecode. One kind is broad: any cipher of xmlsec's `JCEMapper` may wrap a key, as `XMLCipher.encryptKey` takes its algorithm from the document, so `AES-GCM` has `encapsulate`, too; it had before, by other ways.

##### Limits (agreed 2027-01-01)

A limit trades precision for time or size. Which value is right depends on the program, so each is a setting, and a user is told when one matters:

- **One type, `Limits`**, holds them: each `Limit` has a name, a default and what it's for. A run's `LimitMeter` goes with its values and notes what's reached; nothing is global.
- **Set per program**, in a file, and for a run on the command line (`--limit name=value`). A kept scan is reused only with the same limits.
- **Reported where it matters**: an occurrence says which limits were reached on the way to it, also where it has too many names rather than too few, which doesn't make it open, and the CBOM's metadata has the limits used.
- **Reported at the end of a run**: which limits were reached, how often, and the most seen, to choose a value by. Where the analysis stops early, more than that may be needed.

A new limit is judged by the ordinary code it would hit, not only by the programs measured, and has tests of such code on the right side of it. A limit is no excuse for doing work twice: what seemed to need one on callers didn't once that was gone.

Not settings: what ends the analysis where methods keep changing each other's results (`KEEPS_AFTER`), and what follows from how values are kept (63 parameters), and how many reasons a value keeps (8), which changes what's explained and not what's found. The limits for reading providers' registrations aren't settings yet ([C3](roadmap.md)). What isn't a limit isn't called one, either: `overrides` in a CBOM says that not all implementations of a method are known, `unfollowed` that the analysis doesn't follow something; no setting changes those.

##### Sketch: fields kept with their object (D26, agreed 2026-12-30)

**What's wrong today.** What's known is kept where the runtime has it, but for fields:

| | Runtime | Today |
| --- | --- | --- |
| Class | the object | the site creating it, `Origin.New` |
| Array elements, map entries | the array, the map | the same, by the site creating it |
| Arguments, `this` | the call | merged over all callers; classes, and the objects of each, also per input, `MethodInput` |
| Field value | the object | the field's name: one value for all objects of the program |

So a value read from a field carries notes to find out afterwards whose it is: who stored it, into what, read on what. `StoredParam` does so for parameters, `Kept` for constants (built on the branch `stored-in-one-object`, not merged), and `ThisOf`, `Callers.onReceiver`, `ObjectCalls.expand`, `mayStoreElsewhere` and `HeldConstants` work the notes out.

**Proposed**: the object holds its fields, and a call applies what its method stores to the object it's on.

```java
void strong() { alg = "SHA-256"; }     // stores into this.alg: part of its result since part 3
a.strong();                            // this is a: a.alg holds SHA-256, stored by this call
b.weak();                              // b.alg holds MD5
a.alg()                                // returns "alg of this": a.alg, SHA-256
```

1. **What a method stores into what it's given** is part of its result: into `this` and its parameters, by itself or through the methods it calls. It's still interpreted once.
2. **A call fills it in**: `this` and the parameters become the call's objects and arguments. Objects created in the calling method get their fields; what goes into the caller's own `this` or parameters is part of the caller's result in turn.
3. **A field read on `this` or a parameter stays "field f of this"** in the method's result, and a call fills it in likewise. If it reaches a crypto call, the callers are followed up to the objects, as they are today.
4. **An object that isn't known** keeps today's answer. What's stored into one is kept by field name, and added to every read of that field. A read on one gives what's stored into the field of any object.

It's the scoping rule applied to stores: local to the object, or global if nobody knows which.

**What a field holds** is more than the value: the CBOM reports a name where it's chosen, e.g. at `new Conf("SHA-256")`. So each value stays with the call that stored it, as `Hit` has it now.

**What it replaces**: what works out `StoredParam` and `Kept` for objects that are known, see step 4 below. For the others, `StoredParam` and `ThisOf` stay, beside "field f of this".

**What it gives beyond P31's objects set apart**: a place for what a method stores for a class (P36), the objects kept in an object's field (part of P38), and a clone's fields (P44).

**What it doesn't**: an object made in a shared helper is one object (P34). A field overwritten holds both values (P31), as an object's field holds what it does at any time; that takes the order within a method.

**Measured**, throwaway, on the final state of whole runs: which objects each method stores into, applied through all calls. Where a call may run several methods, all of them are taken.

| | Jenkins | Keycloak | WildFly |
| --- | --- | --- | --- |
| Methods interpreted | 14,325 | 30,383 | 40,685 |
| Fields stored into, today's facts | 6,496 | 12,304 | 17,404 |
| Fields of objects, proposed facts | 15,003 | 46,540 | 61,918 |
| Stores into what it's given, per storing method: median, 99%, most | 3, 54, 155 | 3, 82, 194 | 2, 76, 194 |
| Stores applied at calls | 104,763 | 567,457 | 621,459 |
| Time to apply them, one thread | 0.02 s | 0.6 s | 0.1 s |
| Stores on `this` | 97% | 95% | 95% |
| Reads on `this` | 86% | 89% | 88% |
| Reads of a field with several values | 1,501 | 7,907 | 8,583 |
| of these, on fields never stored on an unknown object | 79% | 59% | 64% |

- **The facts are affordable**: 2 to 4 times as many, and applying them costs little.
- **Point 3 is the core, not an extra**: nearly 9 of 10 reads are on `this`.
- **For 21 to 41% of the reads that matter** some store on an unknown object is added, so they gain less or nothing.

**Measured with step 1's code**, `StoresAtCalls` filling `ProgramHeap`:

| | Jenkins | Keycloak | WildFly |
| --- | --- | --- | --- |
| Time to fill the objects, one thread, all rounds | 0.4 s | 1.1 s | 1.3 s |
| Interpretations today | 18,654 | 46,495 | 58,846 |
| More, if fields were read from the objects | 40 | 138 | 181 |
| Fields of objects held | 14,863 | 45,867 | 54,783 |
| of these, more methods to interpret before it's known whether that's all | 79% | 53% | 66% |
| also stored into an object that isn't known | 0.3% | 3% | 3% |
| stored into by a method something unseen may call | 0.1% | 0.1% | 0.1% |
| stored into by a method nothing in the program calls | 0.4% | 1% | 1% |
| complete | 20% | 43% | 29% |

- **Interpreted again** is a lower bound: what these methods return may change in turn.
- **More methods to interpret** are those storing into the field, those calling them, and so on. Only a field a question reads needs them; for all fields together they'd be 5,653, 10,172 and 16,164.
- What changes in the CBOMs isn't known. P31 changed none on the three applications, so a gain there isn't to be expected from telling objects apart alone.

**Where it's kept**: an object's fields belong in the heap, beside what arrays and maps hold: `Facts.contents(object)` of [the design](#32-values-in-one-artifact-analyzer-methodinterpreter-reads-heap-aval-worklist-dependencyorder). `Heap` is an artifact's, though, and grows while methods are interpreted, while an object's fields are filled from every artifact, between rounds. So until there's one table of facts (step 5):

| | Has | One per | Filled |
| --- | --- | --- | --- |
| `Heap` | where objects come from, their classes, what arrays and maps hold | artifact | within a round |
| `ProgramHeap` | the fields of each object, and those of objects not known | program | between rounds |
| `Analyzer.fields` | one value per field for all objects; goes with step 4 below, but for static fields | artifact | within a round |

`StoresAtCalls` works out what goes into `ProgramHeap` and holds none of it. `HeapView`, which follows objects as one method sees them, is what's to read both, so that the interpreter doesn't know where a field is kept. In step 5 the artifacts' heaps become part of `ProgramHeap`, which is then the `Heap`.

**The way there**, each step compared on the three applications:

1. What a method stores into what it's given, beside today's facts: built, `StoresAtCalls`, with the same CBOMs. There's one for the program, filling `ProgramHeap` after each round from the stores and calls of the methods interpreted, so no method is interpreted again for it. A call is applied to every method it may run, in any artifact. What's stored into an object that isn't known is kept as any object's, and `open` says why a field may hold more than that: methods not interpreted yet, and methods something unseen may call: the JDK, a method handle, or what calls entry points. What a method that isn't reached stores is left out (D27).
2. Reads on known objects from the objects, through `HeapView`: built for names and sizes, `String` and `int` fields. `ProgramHeap.held` leaves out the constants only other objects hold.
   - **It waits**: such a read isn't known until what may store into the field is interpreted, asked for between rounds (`FieldsApart.next`). Where that can't all be known, it gives the field's value for all objects, as before.
   - **Nothing is left out where something unknown is stored**: it may be what another object holds, e.g. in a copy made through a getter that could be overridden.
   - **Measured**: 18, 21 and 27 fields read so on Jenkins, Keycloak and WildFly; the CBOMs are the same. The other reads are on `this` or a parameter, step 3.
3. Reads on `this` and parameters as "field f of this": built.
   - **Getters**, for names and sizes. What a method returns says what of it was read from which field of `this`, and what wasn't (`AVal.Split`); a call on objects that are known puts in what those hold (`HeapView.onCall`), one on the caller's own `this` leaves it to the caller's callers, in any artifact.
   - **The split is beside the value, not in place of it**: the value has what any object holds, as before, so whatever doesn't know of the split takes too much and loses nothing.
   - **Only fields worth it are asked for** (`FieldsApart.worthTellingApart`): those with several constants, or one and something unknown. Asking for all took Keycloak 13% and WildFly 17% longer.
   - **Measured** against step 2: the CBOMs are the same, Keycloak takes 6% longer, Jenkins and WildFly as long.
   - **A field of `this` read for the crypto call itself, and an object passed as a parameter**: the callers are followed up to the objects they give, as for classes, and the method is interpreted again with these (`GivenValues`, `MethodInput`). Objects of one class are one input, since what's found is merged in the end. What a constructor or setter was passed is followed from these objects, too.
   - **Only where every caller knows its object**: one that doesn't may give any, so nothing any holds is left out then. Without this, 28 occurrences on Keycloak were lost, WebAuthn's RSA-PSS and Ed25519 among them, which come from a table.
   - **An object must be known whole**: one that may also come from a list, an array, a field or an unknown call may be any, and nothing is left out for it (`HeapView.sitesOf`). Steps 2 and 3 first missed that.
   - **A question waits** for a field to be told apart as interpreting does, for the next round (`ExternalReturns.heldOnceKnown`).
   - **Measured** against the getters alone: the CBOMs of Jenkins and Keycloak are the same; on WildFly, one wrong AES-128 and its key in CXF give way to `unknown`, as only a caller outside the program says the name; no application takes longer.
4. The notes and what works them out go, as far as the heap has the answer. Proposed 2026-12-31, for review. Each was switched off in a throwaway copy, to see what needs it:

   | What | Its question | Off: tests failing | Off: occurrences gone, new on Jenkins, Keycloak, WildFly | Proposed |
   | --- | --- | --- | --- | --- |
   | `ObjectCalls.expand` | what was passed to the constructor or setter of a known object | 27 | 0, 0; 17, 196; 8, 200 | read from `ProgramHeap`, built 2026-12-31 |
   | `ObjectCalls.mayStoreElsewhere` | whether another call may set it | 2 | 0, 0; 0, 0; 2, 5 | whether the heap has one stored into an object that isn't known, built with it |
   | `Callers.onReceiver` | which objects callers call a method on | 6 | 9, 399; 8, 373; 8, 375 | `GivenValues` follows callers up to objects already |
   | `AVal.ThisOf` | which class an object is of that isn't known | 5 | 0, 0; 1, 0; 1, 82 | stays |
   | `AVal.StoredParam` | who passed a field's value, where the object isn't known | not tried | | stays, for these only |

   - **What an object is given** is what's read (`ProgramHeap.given`, `CallResolver.givenTo`): each value in the terms of the method that knows the object, before that method's callers fill it in. So the callers are followed from there as before, saying where a name is chosen, and why one isn't known. A question first has all methods interpreted that may store into the field, in any artifact.
   - **What unreached code gives counts there** (D28): `digest(new Conf("SHA-256"))` in a method that never runs is reported there, marked not reached. What an object holds (`ProgramHeap.held`) is only what reached code stores, D27.
   - **`StoredParam` needn't say the field**: the fields its method stores the parameter into tell (`StoresAtCalls.fieldsStoring`).
   - **What it finds that calls on the object didn't**: those on an object a factory returned, and those through an interface. So on Keycloak a `Cipher` of xmlsec's `XMLCipher.encryptData` isn't said to wrap keys any more, as only `XMLCipher`s that never get there do; and Bouncy Castle's `CCMBlockCipher` is said to encrypt, for `AES$CCMMac`. No name or place changes on Jenkins, Keycloak or WildFly.
   - **WildFly has 12% more methods interpreted**, 61,572 to 69,252, and takes about 1 s more; Jenkins and Keycloak have no more.
   - **Not everything goes**, as was first expected: where the object isn't known, a field's value is still what all callers of what stores it pass.

###### Measured: what a method is given, once per method (2026-12-31)

`GivenValues` works out what a method is given again on every way up to it, hence its limit of 3 calls. A throwaway version does it once per method and what of it matters: each caller's inputs are passed down, and again only when they grow, so that calls in a circle end. Every caller counts, and the inputs stay apart, as before.

| | Jenkins | Keycloak | WildFly |
| --- | --- | --- | --- |
| Questions asked | 52 | 188 | 300 |
| Answers that differ from today's, with 3 calls up | 0 | 0 | 0 |
| Calls looked at, today with 3 calls up | 523 | 4,584 | 7,662 |
| Calls looked at, once per method without a limit | 610 | 10,033 | 12,913 |
| Most methods for one question | 22 | 79 | 136 |
| Questions with more than 16 inputs; most inputs | 0; 2 | 0; 11 | 0; 12 |
| All objects known, some, none | 1, 10, 41 | 20, 49, 119 | 43, 102, 155 |

Without a limit the three CBOMs are the same, about as many methods are interpreted, and `CommonCodeTest.nameFromAnObjectPassedOnFourTimes` passes.

**What callers know doesn't replace `Callers.onReceiver`**; the objects the program creates may, see [`MethodInput`](#what-a-method-is-given-methodinput-agreed-2026-12-31). Asked the same questions, what's known of the objects of `this` gives the same names in every case where all are known. But of the 100 questions `onReceiver` finds names for (11, 39, 50), that's 4. For the other 96 the names come from what it does where an object isn't known: any caller of what stores the field, by class, or for a method only the JDK calls. Asking them without a limit is slow, too: one question about a getter of Jetty's `SslContextFactory` goes through 930 methods and 138 inputs at one of them, and Jenkins takes 49 s instead of 14 s.

The examples of P31 in `CommonCodeTest`, above all those where nothing may be left out, are the check for steps 2 and 3.

##### Sketch: a method interpreted for what it's given (2026-12-30, first part built)

Written before [scopes](#scopes-what-a-call-gives-for-what-its-given-agreed-2026-12-30), which hold the rule. What follows is where inputs come from, what's part of them, and the limits.

Case 4 of step 3 asks which method `conf.getAlgorithm()` runs where `conf` is a parameter. A method is interpreted once for all its callers, so its parameters have neither class nor state there. At run time nothing is asked: the object given has both. So, as close to that as is affordable:

```
interpret(method, input) -> result        input: the receiver and the arguments that matter

digest(Conf("SHA-256"))  -> SHA-256       a getter, on an object with its class and state
digest(Old())            -> MD5           only if some caller passes one
sha(512)                 -> SHA-512       P27, a name put together from what's passed
```

It exists for constants: `Evaluation` interprets the methods on a value's way again with the constants a caller passes (`Analyzer.callsGiven`), at most 16 combinations. New is that an input may hold **objects**, each with its class and what its constructor was given.

- **What matters** is found from the call asked about: the parameters its name or size depends on, by being them, selecting them, or an operation or a call on them. The rest isn't part of the input, e.g. the provider in `getInstance(name, provider)`.
- **Where inputs come from**: (1) the callers, a few calls up; (2) where no caller says which object it is, as it comes from a registry, a list or a framework, the objects the program creates of the classes that have the method, each an input of its own, one alternative of one finding, as the rows of a table are (D17).
- **Two objects with the same class and state are one input.** Where a value was chosen isn't part of it, the route says that.
- **A class belongs to the object passed, not to the parameter** (agreed 2026-12-30). It isn't collected per method, which would mix the callers: `digest(new Conf())` would get the `MD5` of a subclass another caller passes.
- **Limits**: beyond some inputs or calls up, one result for all. Its input is the merge of theirs and keeps the classes of the objects, so that a call on one still runs only what those classes run. The cause says which limit.
- **An object never seen created**, e.g. made by a framework, has no class to pass, only the declared type. There a call runs the one implementation the program has, if it's the only one; that tells the method, not the object's state, so a getter of a constant gets its name and one of a field may not.
- **Lifecycle**: an input and its result live for the question; results are kept by method and input for the run.
- **Order**: after step 4, as interpreting changes shared state until then.

**Built** (2026-12-30): the classes of the objects given, from callers, source (1). `GivenValues` is asked where a value following an argument isn't known, or has several constants, because of a call into the program's code on `this` or a parameter:

- It takes the classes each caller passes, following the caller's own `this` and parameters as far up as they're passed on (`MethodInputResolver`, since 2027-01-01; 3 calls before), and interprets the method for each (`MethodInput`, with the objects of each class since step 3 of D26). Beyond 16 inputs their classes are merged into one.
- The method starts from nothing for its calls, not from what's known for all callers, and what it calls is interpreted for the classes it passes on, up to 8 calls down, in any JAR.
- A caller that doesn't know its object adds what's known for all callers.
- What's stored isn't applied (P36). The objects' state isn't part of the input yet, and source (2) isn't built.

**Measured**, throwaway: for each call of a specified API, the distinct inputs of its method as far as its name or size depends on them, by how many calls up are followed, with a limit of 16 inputs per method. Two calls up on Keycloak, three on the others.

| | Jenkins | Keycloak | WildFly |
| --- | --- | --- | --- |
| Reached calls | 87 | 733 | 380 |
| that need no input | 81 | 580 | 275 |
| with up to 16 inputs | 6 | 138 | 99 |
| with more | 0 | 15 | 6 |
| Inputs of all methods on the ways, all calls, reached or not | 1,303 | 2,451 | 5,603 |
| More methods to interpret to have the callers | 2,900 | 3,823 | 9,776 |
| of, interpreted today | 13,048 | 35,722 | 45,751 |
| Reached calls with an operation or a call on the input | 5 | 96 | 80 |
| of these, with an input known in full | 0 | 7 | 5 |

- **Affordable if it stops early.** Without a limit on the calls up, 61,000 more methods are interpreted on Jenkins and 198,000 on WildFly.
- **Inputs from callers alone give little here**: 12 reached calls at most, five of them sizes in Bouncy Castle, and some have names already. Of the 34 reached `unknown`s case 4 could solve, 31 are in jose4j (24), SSHD (6) and WebAuthn (1), whose algorithms are objects in a registry or table, picked by a name in a token, a connection or a credential. No caller knows which. That's source (2), tried on jose4j since, see scopes.
- Other programs may gain more from callers: it's ordinary code, and `CommonCodeTest` has the examples of P27.
- Keycloak wasn't counted beyond two calls up: interpreting more of its methods overflowed the stack, on maps looked up in themselves, fixed since.

**Not known**: the time of interpreting for each input; what `this` is where a method is called through a framework.

#### What a value says about its possibilities (reviewed 2026-12-28)

Asked because table lookups, choices depending on each other and arrays seemed to share a gap: a value as a flat set of possibilities. Checked on the code and on Keycloak and WildFly, **that isn't so: values mostly hold what's needed, and it's lost after them.**

| Case | What the value holds | Where it's lost |
|---|---|---|
| Table: xmlsec's `SignatureECDSA` looks its name up in `JCEMapper` by its own URI | the ten `ECDSA` rows, as objects | `ObjectCalls.expand`: the rows are made by a constructor calling another, `this(...)`, that isn't in the scan's closure, so all 72 rows are taken |
| Table: `SignatureBaseRSA`, the same | nothing: 17 URIs are one more than `MAX_CONSTS`, and a lookup by too many keys gives nothing, without the limit among its causes | `Heap.lookupObjects` |
| Dependent choices: Elytron's `createKeyPairCredential` sets the size in a `switch` on the algorithm | the size's constants and that the algorithm's parameter selects them (`selectors`) | the finding combines them freely. To check: whether evaluating the size for each algorithm (`Analyzer.callsGiven`) is enough |
| cryptacular's ciphers and modes | both parsed from one string the user gives | nowhere: every combination is possible |
| Arrays: all elements or a choice | elements by the array's creation site, so one array of two and a choice of two arrays differ | `Flow` gives their constants as one set. Read from the code, not tried |

- **The first two hide each other.** Today's CBOMs name xmlsec's RSA signatures only because the lookups of the ECDSA, DSA, EdDSA and HMAC classes return the whole table; the RSA class itself is `unknown`.
- **Fixed 2026-12-28**, with a third defect the tests found: a name a constructor passes on itself, `super("SHA-256")`, was lost, as it was located at the `new`, which passes nothing. It's now located where it's written. A closure takes the constructors delegating to one that stores a field; up to 32 constants are tracked; a lookup by more keys says so (`limit too-many`).
- **In the CBOMs**: Jenkins the same; Keycloak 4,676 to 4,716 occurrences, WildFly 5,783 to 6,030. Gone are rows of the table named by the wrong lookups, and the `unknown` of `SignatureBaseRSA`. New are `Ed25519` and `Ed448` of xmlsec's `DOMSignatureMethod`, the 29 kinds Elytron's `MaskedPassword` maps to a password-based cipher, and, on WildFly, the names Bouncy Castle gives keys read from PKCS#12 files; all had more than 16 names. `HMACRIPEMD160` is gone from the CBOM only: the trees drop a name the translators don't know, the graph has it, as a MAC.
- **Cost**: 37% more methods interpreted on Jenkins, 12% on Keycloak, 10% on WildFly; scans 0.3 to 0.8 s longer in single runs.
- **Objects don't cross artifacts** (traced 2026-12-28). A value leaving its artifact loses which objects a field was read on (`AVal.passed()`: any object's), as ids meant nothing in another analysis. So the answer depends on packaging, against guarantee 2. The same table and call, in one JAR and with the table in another:

  | Lookup | One JAR | Two JARs |
  |---|---|---|
  | by a constant key | its row | every value stored |
  | of a fixed object | its value | every value stored |
  | by a key known at run time | nothing, without saying why | every value stored |

  About 850 of WildFly's 902 other findings of this kind are WSS4J's lookups in `JCEMapper`, by a URI. Dropping what crosses, as a trial, takes 298 occurrences from WildFly's CBOM and 38 from Keycloak's, e.g. a secret key for `SHA3-384`, and gives 16 and 1 `unknown` ones, at the lookups. Jenkins has none.
- **D16, decided 2026-12-28: an object has one identity in the program**, whatever JAR creates it. The program's bytecode is all its JARs; which one a class is in says where code is reported and how work is divided, never what a value is. So a value keeps its objects wherever it's read, and a lookup by a key known at run time only says so, in one JAR as in two.
  Built 2026-12-28: sites are numbered for the whole program (`SiteIds`); a lookup by a method's parameter leaves its artifact with the table's rows (`AVal.Row`), and the call chooses among them; an object's constructor call is found in the artifact creating it (`CallResolver.createdIn`). The three lookups above give the same in one JAR and in two (`PackagingTest`). WildFly's CBOM goes from 6,030 to 5,763 occurrences, Keycloak's from 4,716 to 4,699: 298 and 30 of `JCEMapper`'s rows are gone, 31 and 13 `unknown` ones are new, at the lookups. No measurable cost.

  Getters, built next: what a method returns, and what a static field holds, leaves its artifact with the objects it may be (`AVal.Passed.objects`), so a field read on them, `Algorithm.of("SHA-256").getName()`, is theirs, whichever artifact creates them, calls the factory or declares the constructor. Jenkins's and Keycloak's CBOMs stay the same; WildFly's loses 20 occurrences for one `unknown`, see D17. No measurable cost.

  Left: a map in another artifact's static field, looked up directly, gives nothing but its cause; and a lookup by what a method's callers pass isn't followed up to them, in one JAR or two, but now says so.
- **D17, decided 2026-12-28, for after the scans switch to the graph: a lookup by a key known at run time only gives the table's rows, as alternatives of one finding.** Names that don't fit the API are dropped (D14). Until then it says `unknown`, though what it returns is one of the table's rows. For `JCEMapper` that removed names of other kinds. But CXF takes a WS-Security suite from WSS4J's `AlgorithmSuite` by the policy's name, and the encryption algorithms of its suites, 20 occurrences, are what the application supports: `unknown` loses them. Built 2026-12-28: an object a lookup by such a key may return is marked as one of the map's rows (`AVal.Alloc.row`), its values are one finding's alternatives, each located where its row is made, and a row a caller passes on keeps to that caller and its route. A key that's a parameter of another method than the reading one, e.g. of the constructor keeping the row in a field, is taken as unknown; it was read as the reading method's own. CXF's suites stay `unknown`: they come from a getter that could be overridden, which isn't followed (P16 of the [precision list](roadmap.md#accuracy)).
- **Configuration** as a source of values (guarantee 5) wasn't looked at yet.

### 3.3 Values across artifacts: `DemandCallIndex`, `Workers`, `ExternalReturns`, `CallResolver`, `Callers`, `Flow`, `JarMethods`, `MethodSource`, `ObjectCalls`

**As is.** `DemandCallIndex` (998) keeps one `Analyzer` per artifact as a `Workers.Site`. It answers questions about callers (`resolve`, `select`, `resolveOnReceiver`, `callsReaching`), and publishes summaries between sites. Phase B's own `Analyzer` per JAR reads summaries through a second protocol, `ClientReturns`, which ends in `settle()`/`changedFields()`, and then re-interprets the readers whose summaries changed.

**Observations**

- **An artifact can be interpreted by up to four analyzers**: its site (for callers and summaries), phase B's (for its candidates), and one each for a provider's registrations (`ProviderRegistrations.read`) and a registry's names (`RegistryTables.read`). The first two overlap most. The two read summaries in different ways (`SiteReturns` vs `ClientReturns`), and `ExternalReturns` carries both: 10 methods, of which `settle` and `changedFields` exist for the client only. This is the biggest source of complexity in the engine, and probably also some repeated interpretation. It has also been a source of errors: `9330fda` reverts a shortcut in `ClientReturns` that skipped asking again for what an earlier round had waited for.
- `CallResolver` is an interface with one production implementation, `DemandCallIndex`, and `ExternalReturns` has two, both inner classes of it (plus `NONE` and test doubles). `CallResolver.view` defaults to throwing. They describe "what the rest of the program can tell an artifact", split along history rather than role.
- The name `DemandCallIndex` describes how it started (an index of calls, built on demand). It's now the program-wide value engine: values passed in, summaries between artifacts, objects followed out.
- `Callers` is a static utility (≈750 lines) of walk logic plus records (`Hit`, `Site`, `Call`, `Link`, `Selected`, `Evaluated`, `Arg`) that the rest of the code uses as its location and answer vocabulary.
- There are five location types: `CallSite` (a bytecode fact), `Callers.Site`, `DetectionSite` (sonar's generic `T`), `CodeLocation` (API), and `Flow.Gap.at`. Conversions run between them (`CodeLocations`, `DetectionSite.of`, `Callers.site`).

**Candidate shape**

- **One analyzer per artifact.** Phase B asks the artifact's site for its candidates and their closure as a question, the same way callers are asked for. That would let `ClientReturns`, `settle` and `changedFields` go away, leave one way to read another artifact, and drop `ExternalReturns` to what a site reads. Registrations and registries keep their own analyzers: registrations record guards, which the others don't. Costs to measure: the per-run interpretation count should drop, but memory may grow. Phase B's analyzer drops its fixpoint state once its JAR has settled (`releaseFixpoint`), which took about 6, 7 and 18 percent off the largest heap on Jenkins, Keycloak and WildFly. The release is final, and a site has to keep answering questions. The risk is in accuracy: the candidates' answer has to be final in the same way. The question bits already guarantee that for callers.
- One interface for "what the program tells an artifact", named for that role, or no interface at all if tests can use the real thing on small inputs.
- A rename for `DemandCallIndex` that names the role (D3 lists options).
- Two location types: `CallSite` inside the engine and `CodeLocation` outside. `DetectionSite` stays only as sonar-cryptography's adapter type, and `Callers.Site` folds into one of the two.

**Measured** 2026-12-27 with a throwaway version, phase B asking the site of its artifact for the candidates' closure as a question. The trees, the graph's assets and the CBOMs are identical to today's on all three applications, order included. Middle of three runs for today and D3, two runs for D3 repacked:

| | Jenkins | Keycloak | WildFly |
| --- | --- | --- | --- |
| Methods interpreted, today / D3 | 10,413 / 7,866 | 35,815 / 27,634 | 44,088 / 33,642 |
| Time to scan, today / D3 | 4.7 / 3.6 s | 9.7 / 9.5 s | 10.5 / 10.0 s |
| Analyzers kept, today / D3 | 12 / 79 | 49 / 477 | 83 / 662 |
| Heap live after the scan, today / D3 / D3 repacked | 0.7 / 1.0 / 0.7 GB | 1.4 / 2.8 / 1.9 GB | 1.7 / 3.8 / 2.6 GB |

- The whole run takes the same time. What speaks for D3 is one interpretation of a method, with one set of object ids, and one way to read another artifact.
- The memory is mostly unpacked class files, not values: indexing walks all code, which leaves the class models unpacked. *Repacked* replaces them with new ones of the same bytes after the walks, for at most a few percent of the scan time (WildFly 10.5 to 11.1 s, Keycloak unchanged; runs vary as much). It helps today's code as well: 1.4 to 1.0 GB on Keycloak, 1.7 to 1.3 GB on WildFly.
- With a limited heap, D3 fails on Keycloak at 2 GB and on WildFly at 3 GB. Repacked, it passes both, and fails on WildFly at 2.5 GB, where today's code passes.
- The throwaway version left out the counts of failed methods and unknown-origin reads, and the warning of the cap, which D3 has to keep. Following objects into other artifacts wasn't tried.

**Status**: decided (D3), in steps: 1. `JarModels` repacks what it walked (done); 2. one analyzer per artifact, without `ClientReturns`, `settle`, `changedFields` and `releaseFixpoint` (done: a scan asks `CallResolver.closure`; failed methods and unknown-origin reads are counted over the candidates' closure only, and the cap warned of once per artifact); 3. values carry their route, replacing `CryptoCallIndex`'s search for it.

#### Sketch of a value's route (D3, step 3)

A **route** is the calls a value came down through, from the call in the method where it's chosen to the method of the call asked about. A value comes with the place it was chosen at (`Hit.site`) today; the walk up the callers (`Callers.Walk`) knows the calls between, as linked frames, and drops them. The graph then searches for them again (`CryptoCallIndex.chain`).

```java
/** A call a value came down through, and those below it; the last is into the method of the call asked about. */
record Route(Site site, Route below) {}   // Site: the call, its caller's interpretation and artifact

record Hit(Object value, Site site, Route route, String servedClass, boolean open) {}   // route null: not known
```

A value comes down in two ways:

| | Example | Chosen at | Route |
| --- | --- | --- | --- |
| As an argument | `make("AES")`, `make` calls `create(alg)`, which calls `getInstance(alg)` | `make("AES")` | `make("AES")`, `create(alg)` |
| In a field of an object | `e = new Encryptor("AES")`; `e.encrypt()` calls `getInstance(this.alg)` | `new Encryptor("AES")` | `e.encrypt()` |

In the second, the constructor isn't on the route: it has returned when the cipher is made. The route is the calls the *object* came down through, as their receiver (`Callers.onReceiver` walks them). Where the field's value is taken from every call storing it, as nothing tells which object it is, there's no route, and the answer says so.

Measured 2026-12-27, the findings the graph makes for a caller's value:

| | Jenkins | Keycloak | WildFly |
| --- | --- | --- | --- |
| Route found by the search | 389 | 1,010 | 1,257 |
| Not found: the object is followed to all callers | 290 (43%) | 1,291 (56%) | 2,218 (64%) |
| of these, chosen at a constructor | 290 | 1,257 | 2,021 |
| Steps of the walk | 4,467 | 28,009 | 111,832 |
| Steps reaching a method again another way | 149 | 4,310 | 13,728 |

- So values in fields are most of what gap 1 is about, more than the arguments the search handles. How many of these findings mix the objects of several callers isn't measured.
- **Memory** is no concern: frames are made today, and all of WildFly's kept at once would be about 4 MB.
- **One interpretation** makes the calls comparable: a scan has to use the interpretations the caller index answered with, the same instances, so that a route's calls are the graph's. Then the search goes, with its matching of calls by index.
- A route may pass through methods outside the scanned candidates' closure, in the same artifact. The graph has to take those from the route, where the search stops at them today.

**A value coming down several ways** from one place, e.g. through two helpers: the first way is kept, in the order of the call sites, and the others are counted (decided 2026-12-27). The walk visits each method once, so it finds the first today. What happens to the object on another way may be missed; the count tells whether that matters. Not taken: a finding for each way, up to a limit, which multiplies findings as D12 avoids; one route holding all ways, as a finding would need several root objects, an object's identity being one chain of calls.

Order, each compared on the three applications:

1. **Arguments: done** 2026-12-27. The search is gone, with the matching of calls by index: a scan gets the interpretations the caller index answers with, and calls are compared by identity. Methods on a route that weren't interpreted for the scan are taken from the route, so objects are followed through them. CBOMs and trees are the same; the graph's assets differ in 9 places over the three applications (7 usages, 2 dependencies of MySQL's RSA ciphers on their public key), each more than before, mostly objects now followed through such a method, e.g. a signature Bouncy Castle's `X509CertificateImpl.doVerify` creates is now known to verify. Other ways left out: 149, 4,262 and 12,609 (each question about each call counts its own).
2. **Values in fields**: counted 2026-12-28 and dropped, as it would give 5 findings a route. The findings of a caller without a route:

   | Why there's no route | Jenkins | Keycloak | WildFly |
   |---|---|---|---|
   | Read on a known object, whose calls would be the route | 0 | 0 | 5 |
   | Read from a field of an object not known, every storing call taken | 21 | 895 | 1,825 |
   | The same, read further up and passed down: only the calls below the read are known | 20 | 129 | 110 |
   | In a method the JDK calls on an object it creates, e.g. an SPI's | 248 | 252 | 254 |
   | Nothing known at a caller | 10 | 24 | 39 |

   The case the sketch has a route for, an object followed as receiver, hardly occurs. What's missing is which object is read, not its calls: 720 of Keycloak's 895, and as many of WildFly's, are xmlsec's algorithm table, all its entries at each of ten lookups. Following such an object to all callers of the reading method is right, as they don't choose the value.

### 3.4 Per-artifact scan: `BytecodeScanner`, `ArtifactScan`, `AssetCollector`

**Observations**

- `BytecodeScanner` has 3 `read`, 2 `prepare` and 4 `scan` overloads, with nullable parameters (`callGraph`, `callIndex`, `candidates`, `known`, `artifact`).
  - `read` is phase A and belongs to the program model.
  - Production uses one path: `scan(jar, coords, types, jarCache, callers, null, registries)`.
  - **Tests also run a path production doesn't**: `scan(jar, coords, List<Path> classpath, jarCache, null)` analyzes the whole JAR (`analyzer.analyze()`) without candidates or a call index (`BytecodeScannerTest`, 14 lines, and `InventoryJsonTest`). A test passing there doesn't prove production finds the same thing.
- `CryptoDetector` is built twice per JAR. One instance is a screen (`mayDetect`, `artifact` null, `Flow.of(null)`) and the other is the real detector. The screen only needs the matcher.
- `detect` works out each occurrence's role (provision vs use), its served class and the provider installs, all inline.

**Candidate shape**: one scanner per run, given what the run shares, and one `scan`:

```java
try (Program program = Program.read(artifacts, …)) {   // owns the JAR cache
    ...
    var scanner = new BytecodeScanner(specs, program, values, names);
    scanner.scan(artifact);
}

Program.Artifact           // one artifact, as it sees the program
    coordinates(), jar(), types(), declarations()
```

`Program` exposes `CallGraph`'s `int` method ids, one per copy of a class, and takes strings only where locations and entry points come in. Tests read a small program and call the same `scan`, so they run the production path. The alternatives were passing values and names on each call, and a context object, which would only bundle the constructor's arguments. The screen becomes a `CryptoApiMatcher` predicate. Roles come from a small `Roles` object.

**Status**: decided (D6). Production uses the new `scan` since 2026-12-27 (D2); D6 moves the tests and removes the constructor and the overloads left for them. A test whose result changes is looked at, not just updated.

### 3.5 Findings: `CryptoDetector`, `CryptoCallIndex`, `MethodSummary`, `CallChain`, `Detection`, `Finding`; specs: `CryptoApiSpecs`, `CryptoApiMatcher`

**Observations**

- `spec` depends on `bytecode`, because `CryptoApiMatcher` matches `CallSite`s with `Types`. Specs are data, while matching is detection's job.
- `CryptoDetector` (716) mixes building event trees, variants, caller resolution, `JcaUse` recording and registry translation. It needs a closer read before proposing anything.
- Names: `Detection` is an event (its javadoc says so, after CrySL), and `Finding` is a rooted event tree to report. In the [Level 0](#level-0-what-cryptid-does) vocabulary that's *event* and *finding*.

**Read in detail 2026-12-27**

- An event holds what one API's calls on an object say, not the object: it keeps no identity, so two events don't say whether they're about one key or two.
- A finding is a tree, though objects form a graph: a key given to two ciphers is in both trees, and only equal content brings its copies together later.
- A call whose arguments have several values is processed once to find the choices, then once per combination, up to 16; beyond that they're merged into one finding, where some may be lost (10 findings on Keycloak, 19 on WildFly, none on Jenkins).
- `variants` and `process` pass their state through the fields `multiValued`, `chosen` and `resolved`, set and restored around calls.
- `registered` asks the asset model whether it understands a name, so detection depends on what sonar-cryptography's translators know.


### 3.6 Assets: `StatedAssets`, `TranslatedAlgorithms`, `CryptoAssetModeler`, `AlgorithmNodes`, `OwnModels`, `ValueFactories`, `CryptoContexts`

`AssetAssembler` and `ModeledFinding`, which the observations below are about, went with the trees on 2026-12-28.

The adapter to sonar-cryptography's translators, reorganizer and enricher. The shape is reasonable at this altitude. One thing to note: `CryptoAssetModeler` is thread-local in `BytecodeScanner` because its translators aren't thread-safe.

**Read in detail 2026-12-27**

A finding is changed four times on its way to the inventory: event tree → sonar-cryptography's nodes (`AssetAssembler`) → reorganized and enriched nodes → `ModeledFinding` → `CryptoAsset`s (`AssetCollector`). What limits the result:

- **A node holds one child of a kind.** An algorithm can't have two keys, IVs or parameters, so `AssetAssembler` merges, replaces, or copies the parent. Several workarounds follow from it: `oneIvPerAlgorithm`, `keptInstead`, `withKeys`, and keys sharing a map of children.
- **Within a finding, an algorithm is its name.** Two of one name are one asset with the first's properties (10 cases on Keycloak, 11 on WildFly).
- **Which key belongs to which algorithm is worked out again** in `AssetCollector`, from names (`EC-secp384r1` extends `EC`), after the tree lost it.
- **Code locations go around the model** as strings of file, line and method, looked up again at the end.
- **In the inventory, dependencies are the asset's, not the occurrence's**, and assets are merged by content: a cipher used in two places with different keys depends on both everywhere.

Reproduced on small examples: one `KeyFactory` giving a public and a private key reports the private key alone; a factory with a runtime algorithm reports `unknown` without its key; one cipher initialized with two keys depends on the first only.

Findings modeled as nothing: 312 of 6,723 on Keycloak. 177 hold no value, mostly generic helpers, whose callers' findings hold it. 134 are one choice among several; many are names of another kind of algorithm, rightly left out, but some are real algorithms the translators don't know, e.g. `RIPEMD160` and `WHIRLPOOL` digests and `HMACRIPEMD160`. Nothing tells the two apart, or reports either. These counts are of the places instrumented, so a lower bound: the lost public key is in none of them.

#### Sketch of the object graph (D8)

A finding holds **objects**, what the code does with each (**uses**), and the **links** between objects. The graph is in our own types; sonar-cryptography is behind one interface that takes an algorithm's name, the kind of API and its parts, and gives back our own algorithm properties. It never sees a key together with its cipher.

```java
record Finding(ObjectId root, Map<ObjectId, CryptoObject> objects) {}

/** type: of an object without a call of its own, e.g. a key pair generator's private key. */
record CryptoObject(ObjectId id, Kind kind, String type, List<CryptoEvent> events, List<Link> links) {}

enum Kind { ALGORITHM, FACTORY, KEY, MATERIAL, PROTOCOL, PARAMETERS }

/** The method and site creating it, the path it was reached by, and which product of that site it is. */
record ObjectId(int method, int origin, CallChain path, int product) {}

/** at: the call making the link, to one of the objects. A call's events and links together are one use. */
record Link(LinkKind kind, List<ObjectId> to, DetectionSite at, int argument) {}

/** What an object states: no place, no relations. */
record AssetContent(String name, CryptoAssetProperties properties) {}
```

An event is one call, since 2026-12-27; before, it held all calls of one API on an object, so two `init` calls were one event before any tree was built.

The kinds of the two objects give the kind of link:

| Link | Between | Example | In the inventory |
| --- | --- | --- | --- |
| uses | algorithm → key, material | `init(mode, key, iv)` | two assets, and a dependency |
| part of | algorithm → algorithm | `new GCMBlockCipher(new AESEngine())`, a signer's digest | translated together; an asset of its own if it keeps its own role |
| described by | any → parameters | `GCMParameterSpec`, `ECGenParameterSpec` | properties of the object, no asset; an IV among them is material |
| makes | factory, algorithm → key | `KeyFactory.generatePublic`, `KeyGenerator.generateKey`, a key derivation | a key for that algorithm, where the algorithm is chosen (D19) |

A factory or generator isn't an algorithm: sonar-cryptography models `KeyFactory.getInstance("EC")` as `EC` itself. It's a factory of `EC` keys, and `EC` is reported as the algorithm the keys are for.

The three examples:

```mermaid
flowchart LR
  subgraph one factory, both keys
    KF[factory for EC] -- makes, line 4 --> PUB[public key]
    KF -- makes, line 5 --> PRIV[private key]
  end
  subgraph runtime algorithm
    U[factory for unknown] -- makes, line 4 --> UP[public key for unknown]
  end
  subgraph one cipher, two keys
    C[AES-GCM] -- encrypts with, line 4 --> K1[secret key 1]
    C -- decrypts with, line 5 --> K2[secret key 2]
  end
```

**What makes an object an asset**: being cryptography in its own right, not only making or describing it.

| Object | States |
| --- | --- |
| algorithm, key, material, protocol | itself |
| factory | the algorithm it names, e.g. `EC` for `KeyFactory.getInstance("EC")` |
| parameters | nothing: they're properties of what they describe, but for an IV they hold, which is material |

A part of an algorithm is an asset of its own if it's a complete algorithm keeping its own role, e.g. the digest of a signature, which the signature depends on. An engine under a mode isn't: together they're the one algorithm used, `AES-GCM`. To check against the reference CBOM and CycloneDX's names.

**What a key is for** (D13): the algorithm it names, whoever uses it. `new SecretKeySpec(bytes, "AES")` given to an `AES/GCM/NoPadding` cipher is one key for `AES`, and `AES-GCM` depends on it. So one key is one key whatever the number of ciphers using it and the artifacts they're in, and the reference CBOM has it that way. Today such a key is reported twice, for `AES` by itself and for `AES-GCM` with the cipher, e.g. nimbus-jose-jwt's `AESCBC:104` on WildFly. A known size goes to both: a key for `AES-256`, a cipher `AES-256-GCM`. The `AES` a `SecretKeySpec` names isn't used for key generation, as it says today: the call wraps bytes the code has. Generators, e.g. `KeyGenerator`, say so.

So objects and assets aren't one to one: ten ciphers created alike are one asset with ten occurrences, a mode and its engine are one asset, a signature and its digest two. An object stating nothing says why (D10).

**Alternatives** (D12): a finding isn't split by the values its calls may have. Each object holds its own:

```java
/** One call on an object: what each argument may be. */
record CryptoEvent(ApiSpec spec, DetectionSite at, Map<Integer, Argument> arguments) {}

/** One of the options; each option's values apply together. */
record Argument(List<List<Value>> options) {}
```

- A cipher with 3 names and 4 possible keys is one object stating 3 algorithms, linked to 4 keys, where today it's 12 findings.
- Values are combined within an object only, and over a link only where one object's content needs the other's, as a key's size in an algorithm's name. A limit applies there, and reaching it is reported.
- A name that doesn't fit its API, e.g. a `Signature` of `HmacSHA256`, is dropped from its object, not with a whole combination, and not silently (D14): if none fits, the object states an `unknown` algorithm of the API's kind with the rejected names as the reason, and the log counts what was rejected. Such names come from imprecise values, not from the code: of the findings dropped today, none on Jenkins, 617 on Keycloak and 622 on WildFly, about 94% are from xmlsec's `JCEMapper`, a registry of digests, signatures and ciphers whose every lookup gives them all. Knowing which entry a lookup gives is the better fix, and the count will show it.
- Values from different callers stay in findings of their own, as what belongs together is known there.
- Choices known to depend on each other, e.g. made in one branch, could later be recorded on the options.
- *One of* and *all of* are different: `setEnabledProtocols(new String[] {"TLSv1.2", "TLSv1.3"})` enables both, `b ? "AES" : "DES"` is one. An option therefore holds a list. Today both give the same result; to say *all of*, the values have to tell an array's elements from a choice.

From finding to inventory:

1. Each algorithm, with its parts and parameters, gets its properties through that interface, today from the translators, reorganizer and enricher. One they don't know is still reported, under the name the code gives. Each key and material is made by our own code.
2. A key's size reaches the algorithm using it over the *uses* link, e.g. `AES-192-GCM`. With keys of two sizes, an asset for each size, as for a name with two values.
3. Objects state asset content, which the inventory merges by equality; the events' locations become occurrences. Each *uses* and *makes* link gives a relation at its place. Until D9, the inventory keeps relations per asset.

What goes: `oneIvPerAlgorithm`, `keptInstead`, `withKeys`, algorithms found by name within a finding, matching keys to algorithms by name, and locations looked up by string, and one finding per combination of values with its limit of 16. What stays for now: the translators, and `CryptoCallIndex`, which finds the calls.

To check when building it:

- Reorganizer rules that look at an algorithm and a key together. Checked 2026-12-27, in the bytecode of the rules and by counting what fires on Jenkins, Keycloak and WildFly: the ones for signatures, key agreement and padding that refer to private keys aren't among the 19 rules for Java, so they never run. Three rules do look at keys, and links cover two:
  - A key's type from how it's generated (229 times): `creates` and the product's type say it.
  - A key's size copied to its block cipher (16 times): goes over the *uses* link.
  - A block cipher's key becomes a key *for that cipher*, e.g. for `AES-GCM`, and the plain `AES` the key was made for goes (43 times). Not taken over: a key is for the algorithm it names (D13).
  The other rules join the parts of one algorithm, e.g. an engine and its mode, or move nodes the trees put in the wrong place.
- Cipher suites: `setEnabledCipherSuites` with two suites gives their algorithms today, but a `TLS` without any suite (probed 2026-12-27, not traced).
- Keys made by a factory move from the factory's line to the line making them. By the location rule the algorithm stays where it's chosen; to be checked against the reference CBOM.

What a call creates is in the specs since 2026-12-27 (D11): `creates`, one of `algorithm`, `factory`, `key`, `material`, `parameters`, `protocol`, on the 494 of 548 APIs whose calls create an object; the others are calls on one, e.g. `init`. It's our own classification, by what the API is documented to give. `ApiCreatesTest` fails if a call creating an object doesn't say what, and checks 334 of them against the object's Java type, e.g. `java.security.Key` or Bouncy Castle's `Digest`. sonar-cryptography's contexts, compared afterwards, mix kinds: `KeyContext` has algorithms, factories, keys and parameters. Settled with it:

- A `KeySpec` is `parameters`, what a factory makes a key from; `SecretKeySpec` is a `key`, as it implements `Key`.
- `GCMParameterSpec` and `ParametersWithIV` are `parameters`, and `material` says they hold an IV; `IvParameterSpec` is the IV, `material`.
- A `SecretKeyFactory` is a `factory` whatever it's asked for. For `PBKDF2WithHmacSHA256` the algorithm it names is itself used, not only what the key is for: the graph has to tell these apart by the algorithm.
- A `factory` may also make parameters (`AlgorithmParameterGenerator`) or an algorithm (`JcaContentSignerBuilder`).

Nothing reads `creates` yet; building the graph will.

Steps to build it, agreed 2026-12-27, each compared with the CBOMs of Jenkins, Keycloak and WildFly:

1. One event per call, today's trees made from the events. No CBOM change. **Done** 2026-12-27.
2. The graph, built and tested beside the trees, on the three examples first. No CBOM change. **Built** 2026-12-27: `FindingGraphBuilder`, used by tests only. Compared by the call reported, on Jenkins, Keycloak and WildFly, a finding's graph has every call and value of its trees; the links were checked on examples only. Found while building it:
   - What made an object belongs to the finding, e.g. the generator that knows the size of a cipher's key; what else it made doesn't.
   - The trees also give a finding to a call inside another finding, e.g. `initialize`, when callers pass its values. The graph has no finding of its own for it: the values are in the event of the object's finding.
     So it is across artifacts: Bouncy Castle's `bcpg` creates keys for ciphers `bcprov` creates, and the trees of `bcprov`'s scan gave 357 findings on WildFly for five `SecretKeySpec` calls of `bcpg`. In the graph the key is an object of the cipher's finding, and `bcpg`'s own scan reports it.
   - The provider class that has to be registered for a value to count, `servedClass`, is the value's, not the finding's, so an object can drop just the values whose provider isn't used.
   - An object no specified API creates, e.g. an `SSLParameters`, has no kind: it's known by the calls on it, and *describes* the object it's given to.
   - A constructor calling its super's creates nothing itself, but says what the object is: `SHA3Digest` calling `KeccakDigest`'s.
   - An array's elements are still alternatives, as in the trees: the `Argument` with options comes once the values tell them from a choice.
3. The interface giving an algorithm's properties, over today's translators. No CBOM change. **Built** 2026-12-27, used by tests only: `AlgorithmCatalog.describe(AlgorithmQuery)` gives an `AlgorithmDescription`, and `TranslatedAlgorithms` implements it.
   - The query has the API, the name, the key's size, parameters and parts. The API is a fact of the code; that its spec still has sonar-cryptography's `context` is the implementation's matter.
   - A part says which argument it was given as: `OAEPEncoding` takes two digests, the second for its mask generation function.
   - A description's own assets have their own: PBKDF2's HMAC has its digest.
   - `match` says whether the algorithm is known, with its parts: a mode is none without its engine. An unknown one keeps the name the code gives. A known one the API doesn't create is a misfit (D14); parts aren't checked on their own.
   - Asked for the algorithms in the trees of Jenkins, Keycloak and WildFly that a query can be made of, it gave the same names and properties for 4,730 and others for 71: nearly all where the trees give nothing and it says `unknown`, and a few with two alternative engines. Functions weren't compared: they come from the object's events. Neither were about 12,000 findings with keys, parameters or values from callers; step 4 will.
   - A cipher suite is no algorithm but a named set of them, so it has a question of its own (D15): `cipherSuite(name)` gives a `CipherSuiteDescription`, its identifiers and algorithms. It's no asset: the protocol enabling it lists it. Its digest is its own, for deriving keys, not its signature algorithm's.
4. Objects state asset content, and scans use it. The CBOMs change here; each difference is explained. **First part built** 2026-12-27, used by tests only: `StatedAssets.of(FindingGraph, AlgorithmCatalog)` gives a finding's assets with their places and dependencies, the names rejected, and whether an object had more than 16 alternatives. **Compared** with the trees on the three applications 2026-12-27, see below. **Switched** 2026-12-28; the trees are still there for their own tests, until step 5. Settled while building it:
   - Only a generator says `keygen`: a `KeyFactory`, like a `SecretKeySpec` (D13), makes a key of what the code has.
   - A key that names no algorithm, e.g. Bouncy Castle's `KeyParameter`, is for the one using it.
   - A key's size is the algorithm's for ciphers only, not for signatures, MACs or key agreement. The key a cipher wraps doesn't count.
   - An algorithm given to another is stated by the whole: a mode with its engine is one asset, a signature's digest one of its own.
   - Parameters state nothing themselves, but a salt or password of known length in them is material, as today.
   - Protocols are named by our own rule: `DTLSv1.2` is `DTLS` 1.2 and `SSLv3` is `SSL` 3.0, both `TLS` without a version today.
   - Still in sonar-cryptography's terms: what a Bouncy Castle `init`'s flag means, read from the spec's `context`.
   - Not known to the analysis, so no size today either: the length of an array, e.g. a key of `new byte[32]`, and of `getBytes()`. Worth adding, as it gives sizes of keys, IVs and salts.
   - Compared, distinct assets (trees, graph, both): Jenkins 405, 403, 396; Keycloak 703, 751, 670; WildFly 803, 857, 701. The first comparison found errors in the graph, fixed since:
     - Names that don't fit their API passed as unknown, e.g. a `Mac` of `SHA256withRSA`, or a `KeyGenerator` of `RSA` with an AES key's size. The providers' registrations tell now (`RegistryNames.rejects`): a name registered only for other services doesn't fit; one nobody registers may be a provider's we don't have.
     - A name passed through several methods lost its caller, and the object was followed to all callers. The chain of calls is now found through all of them (`CryptoCallIndex.chain`), also through methods detection doesn't have and calls through an interface. WildFly's IV entries fell from 262 to about 90; Bouncy Castle's key store has its keys itself, not in another JAR.
     - A parameters' second algorithm, a PSS signature's `MGF1`, wasn't stated; parameters set in several branches weren't alternatives; and a digest two algorithms share was given to one.
     - Of two specs matching a call, the one for any signature could win over the call's own: `KMAC` was a digest.
   - Explained and kept: a stream cipher's IV or nonce that only the translators add, without a call giving one; `CAST6`'s GMAC, nine entries in the trees and three in the graph.
   - Open:
     - `KMAC#<init>(...)` has the digests' context in the specs, so `KMAC`'s copy constructor still gives a digest. Correcting it changes today's CBOMs and two baselines.
     - Choices that depend on each other are combined freely: `RSA-256` in Elytron's tool, where 256 is the default size for EC; and cryptacular's ciphers with every mode and padding its users may choose, about 60 of the assets only the graph gives on WildFly.
   - Gaps in the design the comparison uncovered, all in what feeds the graph:
     1. Values and objects see different callers. Values are resolved through the whole program; objects are followed through the methods held for one artifact's detection. A value comes with the caller that chose it, not with the calls between, so the graph searches for them again (`CryptoCallIndex.chain`), taking the shortest way of several, and follows the object to all callers if it finds none, e.g. for a name kept in a field. **A value should carry its route**, best done on one interpretation (D3). It isn't counted yet how often no route is found.
     2. Alternatives can't depend on each other (D12), and whether two calls setting the same thing are in different branches or one after the other isn't known, so they are always alternatives.
     3. A call may match two specs, giving two events for one call. Fixed: `CryptoApiMatcher` takes the most specific, a type's own spec over its supertype's, and one for the call's signature over one for any. `CAST6Engine` extends `CAST5Engine` and was reported as both, in the graph as `CAST5` only; `KMAC` was also a hash; `CryptoProWrapEngine` was also its superclass. Left: a type with two unrelated specified supertypes, Bouncy Castle's `CFBBlockCipher`, a `BlockCipher` and a `StreamCipher`, matches the `init` of both. They say the same, but the trees look each up by its own name (`next`), so both stay until the trees go.
     4. The specs don't say in our terms what kind of algorithm an API takes. The registrations tell for JCA's `getInstance`; elsewhere it's still sonar-cryptography's `context`.
5. What it replaces is removed. **Done** 2026-12-28, the CBOMs of Jenkins, Keycloak and WildFly unchanged. `Detection`, the tree `Finding` and `AssetAssembler` are gone; `FindingGraph` is `Finding`; `ModeledFinding` is `AlgorithmNodes`, which only reads an algorithm out of the translators' nodes; `CryptoCallIndex` follows each object a value may be, with no choosing among them.
   - `AssetBaselineTest` replaces the two tests of the trees: the assets stated on sonar-cryptography's fixtures and Bouncy Castle's provider JAR, and which of the fixtures' expected names aren't among them.
   - Writing it found what the switch had lost, in code using Bouncy Castle's lightweight API, and in none of the three applications: an algorithm named by a parameter set, `AsconParameters.ascon128`, and one named by its key's, ML-KEM and ML-DSA with e.g. `ml_kem_1024`. Fixed.

### 3.7 Reachability, availability, providers: `reach/*`, `Availability`, `ProviderRegistrations`, `JdkProviders`, `ProviderResolution`, `ServiceNames`, `RegistryTables`

**Observations**

- These are about which code may run, which providers serve it, and which names services have. They were spread over `bytecode`, `scan`, `detection` and `reach`, and are now in `reach` and `jca`. They use bytecode but aren't bytecode analysis.
- The layout, checked against the references between classes (2026-12-26), is nearly free of cycles:

| Package | Holds |
| --- | --- |
| `program` | `JarCache`, `JarModels`, `Hierarchy`, `Types`, `CallGraph`, the declarations; new: `Program` |
| `values` | the rest of `bytecode`: `Analyzer`, `Heap`, `AVal`, `CallSite`, `DemandCallIndex`… |
| `reach` | what it has, `Availability` and `ProgramReach` |
| `jca` | provider registrations, installs and resolution, service names, registries, `JcaUse` |
| `detection`, `model`, `scan`, `spec`, `analysis` | mostly what they have |

- `program` moved 2026-12-26, with `MapContracts`, which `JarModels` indexes by. `JarModels` used `CallSite` and `AVal`: its instruction walk now tests calls as `CalledMethod`s (owner, name, descriptor, static), which `CallSite` implements, and creating a call site for a method reference is `MethodInterpreter`'s. 23 members of `JarModels` and `MapContracts` had to become public, used by `Analyzer`, `MethodInterpreter` and `DependencyOrder`: a measure of how much interpretation reads of the program, to narrow when D4 splits `Analyzer`.
- `CryptoApiMatcher` matches `CalledMethod`s too, but still needs `Types`, and `StaticField` from the values: `spec` is free of analysis code only once the matcher moves to `detection`, and `Specs` then holds the specs alone.
- Existing classes move group by group, when the step that needs them comes, each move a commit of its own: `program` before `Program` is written, `reach` and `jca` during D2, and what's left of `bytecode` becomes `values` at the end. Moving all at once would be one large diff, including classes D3 and D4 reshape or remove; moving all last would have `Program` move too.

**Status**: decided (D7), packaging only.

## Cross-cutting

| | Observation | Where |
| --- | --- | --- |
| X1 | `null` as "none" or "not computed" in parameters and fields: "or `{@code null}`" appears 160 times in javadoc | `Analyzer` 18, `DemandCallIndex` 14, `MethodEnv` (now `Reads`) 12, `Callers` 11, `ExternalReturns` 9, `BytecodeScanner` 7 |
| X2 | Two method identities, two class-name conventions | 3.1 |
| X3 | Public mutable state | `Analyzer.interpretations`, `Analyzer.failedMethods` |
| X4 | Phase names ("phase A", "phase B") in class and method docs instead of what the step produces | `AnalysisRun`, `BytecodeScanner`, `DemandCallIndex` |
| X5 | `docs/architecture.md` names classes that no longer exist: `CryptoEventDetector`, `CryptoEvent`, `FindingParts`, `Translation`, `Loc`; and `RuleTable`, now in the tests only, as part of the pipeline. `CryptoEvent` becomes right again with D0 | docs |
| X6 | Logging and timing mixed into logic | `AnalysisRun`, `BytecodeScanner` |

## Improvements to make on the way

- **One type for a call's method.** `MethodFacts.Call` and `CalledMethod.Named` hold nearly the same. `Call` can implement `CalledMethod`, and `GraphFacts` and `JarModels.referencedMethod` share how a method handle is read.

## Decisions

Taken one at a time, in this order. Each one gets options, costs and a recommendation when it comes up.

| | Decision | Level | Status |
| --- | --- | --- | --- |
| D0 | The vocabulary: program, reach, values, finding, asset, inventory; an event is part of a finding | 0 | decided 2026-12-26 |
| D1 | API: drop `AnalysisEngine`, take merging out of `CryptoInventory.Builder`, report limit counts | 1 | decided 2026-12-26, the builder kept 2026-12-27; done but for the counts, after D3 |
| D2 | `AnalysisRun` as steps returning values (`Program`, `ProgramReach`, scans, `Served`), the program always read | 2 | decided 2026-12-26; done 2026-12-27 |
| D3 | One analyzer per artifact; one "rest of the program" interface; rename `DemandCallIndex` | 3.3 | decided 2026-12-27, measured; in three steps, two done |
| D4 | Split `Analyzer` into named parts behind a small facade | 3.2 | open |
| D5 | One method identity (`int`) and one class-name convention inside the engine | 3.1 | open, measure first |
| D6 | One scanner per run with one `scan(artifact)`, tests run it; screen as a matcher predicate | 3.4 | decided 2026-12-26 |
| D7 | Packages: `program`, `values`, `reach`, `jca`; `spec` free of `bytecode` | 3.5, 3.7 | decided 2026-12-26: moved group by group, as steps need them |
| D8 | A finding as a graph of crypto objects with our own links, sonar-cryptography's translators kept for one algorithm at a time | 3.5, 3.6 | decided 2026-12-27, sketched |
| D9 | Dependencies of an occurrence, rather than of an asset | 1, 3.6 | open, after D8 |
| D10 | Say why a finding or a choice gives no asset, e.g. a name no translator knows | 3.6 | open, after D8 |
| D11 | How the specs say, in our own terms, what kind of object a call creates | 3.5 | decided 2026-12-27: `creates`; done |
| D12 | One finding whose objects hold their alternatives, rather than one for each combination of values | 3.5 | decided 2026-12-27, sketched |
| D13 | A key is for the algorithm it names, not for that of the cipher using it | 3.6 | decided 2026-12-27 |
| D14 | A name that doesn't fit its API is dropped, but said: `unknown` with the reason if none fits, counted in the log | 3.6 | decided 2026-12-27; the catalog says `MISFIT`, the rest in step 4 |
| D15 | Cipher suites are asked for on their own, not as algorithms | 3.6 | decided 2026-12-27; `cipherSuite` in the catalog. After step 4: specs for the suites and protocols set on `SSLSocket`, `SSLEngine` and `SSLParameters`, where only `SSLServerSocket`'s suites are covered |
| D16 | What a value says of the objects a field was read on when it leaves its artifact | 3.2 | decided 2026-12-28: the same as within it, an object has one identity in the program |
| D17 | What a lookup by a key known at run time only gives | 3.2 | done 2026-12-28: the table's rows, as alternatives of one finding |
| D18 | Sizes of an object with several names | 3.6 | decided 2026-12-28: left out where there are several names, even of a single size since D17, as is what a generator initialized again makes; pairing them is P1 of [the roadmap's accuracy list](roadmap.md#accuracy) |
| D19 | Where a key is reported | 3.6 | done 2026-12-28: where its algorithm is chosen, not at the call creating it, often a helper many callers share |
| D20 | The value analysis designed afresh | 3.2 | shape agreed 2026-12-29: the program read once, methods instead of JARs as units, facts asked for in rounds; rounds and the single read measured, for it; the way there decided: in place, in six steps |
| D25 | What a call gives, and where it's kept | 3.2 | agreed 2026-12-30: a call gives what the method gives for its input; interpreted once and filled in per call, again where the input decides, each checked against the other |
| D26 | Where a field's value is kept | 3.2 | agreed 2026-12-30: with the object, a call applying what its method stores to the object it's on; the facts are built beside today's (`ProgramHeap`, filled by `StoresAtCalls`), names and sizes come from the objects read, directly, through getters, or as callers give them, steps 2 and 3 |
| D27 | Whether what a method stores counts if it never runs | 3.2 | no, decided 2026-12-30: only what a method reached from an entry point stores does; all of it where reachability isn't known, or the use itself isn't reached; built with step 2 of D26, `ProgramReach.mayRun` |
| D28 | What the heap does with what code that never runs stores | 3.2 | decided 2026-12-31: it counts for what an object is given, so that names chosen in unreached code are reported there as not reached, never for what an object holds; built with step 4 of D26 |
| D29 | In which order the value analysis is finished | 3.2 | agreed 2026-12-31: one-way dependencies, one table of facts, one way to follow values, then objects; improvements of what's followed after that. The first is built |
| D30 | What limits the analysis, and who sets it | 3.2 | agreed 2027-01-01: each limit has a name, a default and a setting per program, and the CBOM and the run's summary say where one was reached, [below](#limits-agreed-2027-01-01). Defaults are to do for ordinary code, not only for the programs measured |
| D31 | Where a value is said to be chosen, if a caller chooses it by what its own caller passes | 3.2 | agreed 2027-01-01: only where what decides is chosen, not at callers in between that translate it |

What's still open of these, D1's counts, D4, D5, D7's moves, D9 and D10, is in the [roadmap](roadmap.md), which has the order of work since 2026-12-28. The order kept here until then: findings as graphs, one analyzer per artifact, the scans switched to the graph and the trees removed, all done.

## Log

- 2026-12-16: first pass, levels 0 to 3 from reading the code. Levels 3.5 and 3.6 not yet read in detail.
- 2026-12-26: rebased on `main` at `74cc386` and checked against the code; corrected D1 (who uses the builder), D2 (when reading is skipped), D3 (up to four analyzers, the memory `releaseFixpoint` saves), D6 (test uses) and X5. D0 decided: *reach* added as the sixth noun, since reachability had no concept behind it while D2 needed one; keeping five nouns was the alternative.
- 2026-12-26: D2 decided: always read the program. Fixed the cached-run bug it uncovered.
- 2026-12-26: D1 decided and split; `AnalysisEngine` dropped for `Specs`. Working order revised: what `Program` depends on is settled on paper before D2, and D3 is measured right after it.
- 2026-12-26: D7 decided: the layout, and moving group by group.
- 2026-12-26: D6 decided: one scanner per run. `CallGraph`'s method ids are `Program`'s. The `program` classes moved to their package.
- 2026-12-26: `Program` written, with the run, the call index and the tests on it. Asked whether the ClassFile API could replace our own types: mostly not, since `ClassInfo`, `MethodFacts` and the declarations are what's kept of the whole program, where class models would keep every class file's bytes; it did give the two improvements listed.
- 2026-12-26: `ProgramReach` written, `Availability` moved to `reach`.
- 2026-12-27: `Providers` and `Served` written, the provider classes moved to `jca`.
- 2026-12-27: one scanner per run, `scan(artifact)`, in production; the tests still use the overloads.
- 2026-12-27: `InventoryMerge` written, which completes D2. D1 revised: a small `CryptoInventory.Builder` stays public.
- 2026-12-27: the scanner tests moved to `scan(artifact)`, through `Scans`, which wires a program as a run does; the specs-only constructor and the other overloads are gone. Two of these tests expect what production doesn't give: a value no analyzed caller passes is an `unknown` asset with its cause, not nothing; and an object passed through two or more methods of its JAR that call no specified API loses the calls made on it (`KeyGenerator.init(192)` gives `AES`, not `AES-192`), as only candidate methods are detected on. The second was a gap in production, see the next entry.
- 2026-12-27: objects are followed through every method interpreted, not the candidate methods alone (`JarMethods`): the helpers were interpreted already, as what the candidates' values depend on, and dropped before detection. Findings still come from candidates only. In the CBOMs of Jenkins, Keycloak and WildFly 21 locations change, each more precise, e.g. `HKDF-SHA-256` for `HKDF`, and public keys no longer taken for secret ones; no measurable time.
- 2026-12-27: looked again at the purpose. Values are mostly settled; the planned improvements land in findings, assets and the inventory, not reviewed yet. Probed: objects passed to, or made by, a helper lose a key's size when the helper is in another artifact (`AES` for `AES-192`), or is called through an interface, where values don't. Five guarantees agreed, D3's purpose with them (one interpretation per method, which following objects across artifacts needs), and the order revised.
- 2026-12-27: read findings and assets (3.5, 3.6). They don't meet guarantees 3 and 4: the relations are lost in sonar-cryptography's trees, which hold one child of a kind.
- 2026-12-27: D8 decided: a graph of our own, sketched on the three examples. The specs' contexts don't tell a key from a key derivation or a curve, so D11 was added.
- 2026-12-27: recorded sonar-cryptography's limitations and [design rules](sonar-cryptography.md) to keep it from shaping ours. The sketch of D8 changed for them: a factory isn't an algorithm, an unknown name is still reported, translation is behind an interface in our types; D12 added.
- 2026-12-27: D11 decided and done: the specs say what a call creates.
- 2026-12-27: names reviewed by what they carry: `CryptoObject`, `CreationSite`, `AssetContent`, `CryptoAsset`; what makes an object an asset.
- 2026-12-27: D12 decided: one finding, its objects holding their alternatives. Probed: an array's elements and a choice between two arrays are reported alike.
- 2026-12-27: one event per call, `CryptoEvent`; then findings as graphs, `FindingGraph`, beside the trees and used by tests only.
- 2026-12-27: D13, D14 and D15 decided: what a key is for, names that don't fit their API, cipher suites.
- 2026-12-27: `AlgorithmCatalog`, the one door to sonar-cryptography's knowledge of algorithms, in our own terms.
- 2026-12-27: compared the graph's assets with the trees' on Jenkins, Keycloak and WildFly, and fixed what the graph got wrong.
- 2026-12-27: checked the reorganizer's rules on keys: those feared for D8 never run for Java.
- 2026-12-27: listed the gaps the comparison uncovered; D3 is measured before the scans switch to the graph.
- 2026-12-27: D3 measured and decided: the same results with a quarter fewer interpretations; the memory it adds is halved by repacking class models, which comes first.
- 2026-12-27: one analyzer per artifact; registrations and registries keep their own. The trees, the graph's assets, the CBOMs and the counts are the same.
- 2026-12-27: sketched a value's route. Counted what the graph's search for it misses: 43 to 64% of the findings of a caller, nearly all for values stored by a constructor.
- 2026-12-27: values passed as arguments carry their route, in place of the graph's search for it.
- 2026-12-28: counted why values in fields have no route: the object read isn't known, hardly ever its calls.
- 2026-12-28: asked whether the design holds up. From findings to assets it does: what comparing found was fixed without changing its shape. Guarantee 1 is met; 2 and 4 in part, objects not being followed into other artifacts and D10 open; 3 in the graph but not in the inventory (D9); 5 isn't tested. Routes for values in fields dropped; what a value says about its possibilities is reviewed next.
- 2026-12-28: reviewed what a value says about its possibilities. No new shape is needed for the cases that prompted it: two defects after or around the values account for most of what was lost. Fixed, with a third.
- 2026-12-28: traced WSS4J's table lookups: a value crossing artifacts loses its objects, so answers depend on packaging. D16 added.
- 2026-12-28: getters give the same across artifacts as within one; D17 added and decided. One spec for each call, the most specific.
- 2026-12-28: the scans use the graph. Switching found what comparing next to the trees couldn't: a provider's class that serves no use was left out by location, which let the keys of all of Bouncy Castle's generators through once they were at the call they share, so the condition is now of an asset at a location; and the reference CBOM lost 30 keys reported at the call creating them (D19). What's put off is listed in [the roadmap's accuracy list](roadmap.md#accuracy).
- 2026-12-28: the trees are gone (step 5). The baseline that replaces their tests found parameter sets lost in the switch; fixed.
- 2026-12-28: D17 built. With a table's many names, two rules of stating assets changed: names an API rejects are dropped before alternatives are limited, and the limit leaves out sizes and parts but no name (`JCEMapper`'s ciphers come after 16 digests and signatures, and were cut); and several names take no size at all, as 1024 bytes meant for a HMAC gave `AES-8192`.
- 2026-12-28: looked at where the review ended up. From the run to the assets the code reads as named steps; how values and objects are followed doesn't yet, about eight classes and 10,450 lines in `bytecode`: one idea, D17, changed 12 source files. And what's worth following can't be told from comparing CBOMs: next is to [measure their quality](quality-plan.md), then to simplify values by what that shows. P16, D9 and D10 wait for it.
