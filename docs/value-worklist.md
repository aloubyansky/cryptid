# One worklist for values, within and across artifacts

A design note, started 2026-12-15, for the roadmap's *One worklist for values* (Performance and operations). Status stays in the [roadmap](roadmap.md); this note records the design, the decisions as they're made, and the measurements that decide them. Steps 1 and 2 are built; steps 3–6 were measured and not taken.

## Why

A question detection asks, e.g. what a method returns or what is passed to a parameter, gets its answer from three mechanisms today, each re-entering the others:

| Mechanism | Where | How it re-enters |
| --- | --- | --- |
| Rounds over a closure | `Analyzer.analyze` | Methods settled in the order of their dependencies (`DependencyOrder`), then rounds interpreting again every method something it read has changed for, found by scanning what each read (`stale`) |
| Targets settled on demand | `Analyzer.ensureSettled` | A method a call resolves to by its receiver's class, not in the closure, interpreted inside the interpretation reading it, up to 32 deep, skipping those on the stack |
| Summaries across artifacts | `DemandCallIndex.prepare`, `Cycles`, `summarize` | Made before an analysis, for the calls its closure makes to other artifacts, recursively in the asking thread, with cycles found by Tarjan over the closures and left without a summary; made without holding the locks an analysis takes, since making one interprets in another artifact |

Each fix to the order of questions has been about a value read before it was known: the `limit summary` causes (2026-12-14), targets found by the receiver's class (2026-12-15), and the open issue 1 of *Settling on demand* in the roadmap, a call to another artifact from a method settled on demand, opaque or not depending on which question prepared it. Fixing that one within today's design adds a fourth mechanism: analyses that return the calls they couldn't read, and callers preparing them and analyzing again, with locks released in between.

## What stays

- **Values only grow.** An `AVal` merges, a field is the union of what's stored into it, a method's summary the union over its interpretations. This is what makes the order of work irrelevant to the result (see *Order independence*).
- **`MethodInterpreter` is the transfer function.** Interpreting one method, given what it reads, is unchanged; what changes is what decides when it runs and how its reads are answered.
- **Change tracking by what was read.** Today each interpretation keeps what it read and the version each had (`Analyzer.memos`, `changedAt`, `Heap.Tracker`). The worklist keeps the same facts, turned around: each input knows its readers.
- **The questions' API.** `Analyzer.analyze(methods)`, `DemandCallIndex.resolve`, `select`, `resolveOnReceiver` and `ExternalReturns.evaluated` keep their shapes for detection; they become requests to the worklist and waits for their answers.

## The model

**A unit** is a method in its artifact. **An input** is a place a unit's interpretation reads (agreed 2026-12-15: the worklist is designed around places, so that finer places later don't need another rewrite):

- a static field, or an instance field as one value per field, as today (`Analyzer.fields`);
- what a method returns, and whether it returns its receiver;
- in the heap, an origin's recorded facts, a map's entries, an array's elements, the objects a method returns;
- later, an object's field (see *Places per object*).

A unit's interpretation reads inputs and writes inputs: the fields it stores into, its own summary, heap facts. A read records an edge from the input to the reading unit. A write that makes an input grow queues every unit reading it.

```mermaid
stateDiagram-v2
    [*] --> Queued: asked about, or read by another unit
    Queued --> Interpreted: a worker interprets it
    Interpreted --> Queued: an input it read grew
    Interpreted --> [*]: nothing it read grows any more
```

**Running a unit is one interface**: given what it reads, it writes its outputs. Today that's interpreting its bytecode (`MethodInterpreter`); later it may be evaluating a value graph (see *Later: a value graph per method*). The worklist doesn't depend on which.

**A read of a unit not interpreted yet** queues it and gives nothing yet (`AVal.NONE`), not an open value: since values only grow, nothing yet leaves no trace, and the reader is queued again when the summary arrives. This is the difference from today, where such a read gives an open value with a `limit summary` cause that stays. It covers reads within an artifact and across artifacts alike: a call to another artifact's method is a read of that unit's summary, so there is nothing to prepare beforehand.

## Execution

**A queue per artifact** (proposed 2026-12-15; a queue per state was considered: only *queued* has work, the others are bookkeeping on the unit, and consumers picking units of any artifact would need the analyzer locks back). An artifact's `Analyzer` isn't thread-safe and holds its fields, memos and heap, so one worker at a time drives it: a worker claims an artifact with queued units, interprets them until its queue is empty, and releases it. A read of another artifact's unit posts it to that artifact's queue and gives nothing yet. No worker waits on another, so there is nothing to deadlock.

**What a worker picks next** doesn't change the result (see below), but changes how many times units are interpreted again. Picking a unit's dependencies before it, as `DependencyOrder` does, is a priority, not a rule.

**Specialization stays read-only.** Re-interpreting a method with the constants a caller passes (`Analyzer.specializedCalls`, `ExternalReturns.evaluated`) freezes the heap and stores nothing; it reads the fixpoint, so it runs once what it reads is settled, as an answer does.

## Questions

Detection asks one question at a time per thread and needs the answer before going on: what a caller passes leads to that caller's callers. So a question can't wait for the whole run to finish. It's answered when nothing it depends on is queued or being interpreted, transitively.

**A count per question** (agreed 2026-12-15). A question has an id and a set of units, its roots at first; a unit in the set reading another brings it in; the question is answered when none of its units is queued or being interpreted.

- **Sets as bitsets of question ids per unit.** A unit reading another ORs its bitset into the other's, and on, so a question's set is everything its roots read, transitively. Bitsets only grow, so spreading them costs at most units × questions / 64 word operations over a run: Keycloak asked 233 distinct questions when last measured and its questions about callers interpret about 14,000 methods, so even 1,000 questions are 128 bytes a unit, about 2 MB.
- **A pending count per question.** A unit queued counts once for each question in its bitset, and stops counting when its interpretation ends. That's a loop over its set bits on each queue operation, on the hot path, so measured in step 2.
- **Count before uncount.** The units an interpretation brings into a question's set are counted before the interpretation's own count drops, so a question never sees zero while its set is still growing.
- **Ids aren't reused.** A finished question's bits stay in its units' bitsets and stop mattering. A follow-up question, e.g. the callers of a caller, is a new question with a new id; its units already settled count as done, so an answer known already returns at once.

Considered and not taken:

- **Rounds of questions.** Detection collects the questions it can ask, the worklist runs until no artifact has work, the answers are read, the next round asks what they lead to. Detection becomes rounds, and one slow artifact holds a round.
- **Waiting for the artifacts involved.** A question waits until every artifact its units reached has nothing queued or running. No per-unit bookkeeping, but it starves: an artifact many questions share, e.g. bcprov, may never be idle while other questions keep giving it work, so a question whose own units there are done waits for the others, at worst until the run ends.

## Order independence

With values only growing and interpretation monotone, any order of work that interprets again every unit whose inputs grew reaches the same least fixpoint, so answers don't depend on the order of questions or on threads, by construction rather than case by case.

**The caps are the exception.** Where a value is cut off, what's kept depends on what came first: `AVal.MAX_CONSTS` (16 constants, then `limit too-many`), `MAX_CAUSES` (8, then `limit causes`), `MAX_STORED`, `MAX_PARAMS`, `Analyzer.MAX_COMBINATIONS`, and `MAX_ROUNDS` (10 rounds, then not converged). To decide: caps that choose deterministically, e.g. the smallest constants and causes in their order rather than the first ones, and a cap on interpretations per unit instead of rounds, reported when reached. Measured first: how often each cap is reached on Keycloak, Jenkins and WildFly. *Checked 2026-12-16 (step 3):* the value caps keep the first in their order or absorb, whatever order values merge in, so only the cap on interpretations can depend on order, and it isn't reached.

**What it removes:** issue 1 of *Settling on demand*, the depth cap (issue 2), methods skipped while on the stack (issue 3), and cycles across artifacts left without a summary: their values simply converge.

## Places per object

*Measured 2026-12-16 and not taken: no CBOM entry of the three benchmarks changes, even as an upper bound; see step 4 under* Steps.

The step after the worklist within one artifact, agreed 2026-12-15 as the direction: telling instances apart where it helps accuracy. Today a field is one value for all instances; only a stored parameter is tagged with the objects it was read on (`AVal.StoredParam.objects`), which `ObjectCalls` resolves through the calls on those objects. Constants stored directly merge across instances, and a setter then a getter is a miss (`HeapPrecisionTest`). Merged fields appear at about 70% of the sites reporting several or open values (roadmap, *What widens values*).

- **Objects keep their identities.** Allocation sites with one level of factory context (`AVal.Alloc`), call results, the receiver; no change.
- **Fields become places in `Heap`**, next to map entries and array elements: a value per object and field, the stores on known objects; a value per field for stores on receivers of unknown origin; the union per field, as today, for reads on receivers of unknown origin.
- **Effects on parameters become part of a method's summary**, `this` being parameter 0 of an instance method. Most stores are `this.f = ...` in constructors and setters, or `f.alg = ...` on an object passed in, where the receiver is only known at the call. A method's summary gains what it stores into its parameters' fields; a call applies it to its arguments' objects. In the worklist: the caller reads the callee's effects as an input, applying them grows the objects' fields, which queues their readers. With effects applied at the calls, a store on a parameter of an analyzed method isn't a store of unknown origin.
- **A receiver is of unknown origin** only where its objects come from what isn't followed: an opaque call's result (the JDK, a library not analyzed), a parameter of a method code not analyzed calls, a field or element read on such an object.
- **Escape decides what a read on a known object takes.** An object could be such a receiver only if it reached code not analyzed: passed to an opaque call, stored where it's no longer followed, returned to callers not analyzed. A read on objects that never escaped that way takes their own values only, which are complete; a read on an object that escaped takes its own value and the stores of unknown origin, which may have been on it. Escape is tracked per object, as the heap tracks it for arrays today (`leaked`, what an interpretation lets leave). Measured with it: how many reads on known objects take stores of unknown origin.
- **The time dimension stays merged** in this step: no order between stores, no store replacing another. Object A's field holding `AES` and object B's `DES` is the gain; the state before and after a call is the next section's.
- **Open:** whether the stored parameters' tags and part of `ObjectCalls` become unnecessary, or stay because they say where a value is chosen; more context for factories only where a measurement shows objects merged.

## Overwriting stores within a method

*Not taken 2026-12-16, with places per object; see step 5 under* Steps.

The step after places per object. With places per object, `Foo a = new Foo(); a.alg = "AES"; helper.configure(a);`, `configure` storing `"DES"` into its parameter's `alg`, gives `a.alg` both `AES` and `DES`, though read after the call it can only be `DES`. Defaults overwritten are common in crypto code: a field initialized to `SHA-1` then set from configuration, a builder's default algorithm then its setter; today's CBOM reports the default as a possible algorithm too, an over-report rather than a miss.

A store replaces an object's field only where all of these hold:

1. **Order within the method.** Objects' fields are followed along the method's paths, as locals are, merged where paths join, with stores and callees' effects applied in program order.
2. **Effects that are certain.** A callee's effect replaces only if it stores on every path through the callee; one on some paths adds.
3. **One object per allocation site.** A `new` executed once, not in a loop, is one runtime object; a store on an object of a site in a loop adds, since it's one of many.
4. **Until the object escapes.** Once it reached code not analyzed, or a field other threads may read, stores add again.

**It keeps the worklist's guarantee** as long as the order stays inside a method's interpretation: each interpretation computes its overwrites from scratch, and what a method exports, its summary and its effects, still only grows, so the fixpoint across methods stays monotone.

Measured first: the sites where the CBOM reports a default next to the value replacing it.

## Later: a value graph per method

The roadmap's *A value graph per method* (deferred 2026-12-12): each method built once into a graph of constants, parameters, field reads, callees' results and merges guarded by branch conditions, then evaluated with what's bound. In the worklist it would make running a unit again re-evaluation rather than re-interpretation, of the part depending on what grew; specialization another binding; program order, for overwriting stores, part of the graph; a call whose target depends on its receiver a node resolved by the receiver's objects, which settling on demand does by hand; and slicing by argument the part of the graph above it. The costs are the roadmap's: the heap's objects and aliasing as nodes, conditions as gates, a whole-program evaluation across artifact views, memory, and a rewrite of the interpretation layer. It's independent of the worklist, which decides when a unit runs, not how cheaply, so it's decided by step 1's measurement of how much time goes into running units again.

## Steps

Each step on its own branch, measured against `main` before the next: WildFly methods asked alone against the whole JAR (5 differing today, by a cause only), the benchmark from an empty work dir (medians of 4: Keycloak 29.0 s, Jenkins 15.7 s, WildFly 30.6 s on 2026-12-15), CBOMs compared entry by entry, and the e2e tests.

1. **The worklist within one `Analyzer`.** Inputs keep their readers; a queue replaces the rounds and `stale`'s scans; a read of a method not interpreted yet queues it and gives nothing yet, replacing `ensureSettled`'s nesting. `analyze(methods)` queues the methods and runs until the queue is empty. Tests: `QuestionOrderTest`, `DispatchClosureTest`, a chain through a method on the stack (issue 3). Measured besides: interpretations per unit at the fixpoint (`Analyzer.interpretations`) and the share of time going into running units again, which decides the value graph.
   *Done 2026-12-16.* `Worklist` holds the units (methods by id), their readers by input and the queue; `Analyzer.run` interprets from it, a method at most 20 times an analysis (`MAX_INTERPRETATIONS`, replacing the 10 rounds and the depth of 32). Nothing yet is `AVal.PENDING`, told apart from `NONE` by identity: a summary made that is no value, e.g. of a method that always throws, must stay `NONE`, or the code after such calls lost values (WildFly lost two `SHA-256` occurrences in nimbus's `ECDH*CryptoProvider` until they were told apart). What's computed from it is pending too, a call's result through string methods included, so a reader's answer keeps no trace of reading early; `WorklistTest` covers a getter found by the receiver's class reading a field its caller writes after the call. Measured against `main`: WildFly methods asked alone differ from the whole JAR in 2 of 5,383 instead of 5, by a cause only (gson's first computed cause, a protostream `primitive` limit: caps, step 3); no interpretation fails, whole or asked alone; CBOMs identical on Keycloak, Jenkins and WildFly; medians of 4 runs Keycloak 28.9 s (`main` 29.7), Jenkins 16.2 s (16.3), WildFly 31.7 s (31.5). Interpreting the 670 WildFly JARs whole takes 1,423,758 interpretations for 967,371 methods, `main` 1,414,910: interpretations again are about a third of all, not dominating, which leaves step 6's condition unmet so far.
2. **Across artifacts.** Summaries of other artifacts' methods become reads of their units; a queue per artifact and workers; the questions wait by a count per question. Removes `prepare`, `Cycles` and the locks' rules. Tests: the reproduction of issue 1, a cycle across two artifacts getting values, questions from two threads.
   *Done 2026-12-16.* `Workers` holds a site per artifact (its analyzer, an inbox, whether it's scheduled), the ready sites, and the questions: ids, open ones as bits, a count each. A thread asking works on ready sites until its count is zero, each site's messages then its queue, holding only that analyzer's monitor. `DemandCallIndex` publishes a method's summary each time its interpretation changes it, to the sites that read it, by message; a request carries the asking questions' bits, spread in the method's artifact through what it depends on (`Analyzer.ask`: the instructions' dependencies, the summaries its latest interpretation read, the other artifacts' methods it read). Phase B's own analyzer is a client: `Analyzer.analyze` interprets, waits for what it read to be final (`ExternalReturns.settle`) and interprets its readers again until nothing changed. Tests: `ExternalOrderTest` (issue 1, both orders), the cycle across two JARs now gets `SHA-256` (`returnedValuesInCyclesAcrossJarsAreSummarized`), two threads asking the same questions five times get one thread's answers. Three holes, found by WildFly's CBOM differing from run to run, each fixed: a change published before a question reached the method wasn't counted for it, so a request for a summary made already posts a message to the reader's site after it, counted for the question; detection's cache of results held only the methods asked, so what else was in it, used for the calls setting up objects (`ObjectCalls`), depended on other threads, and it keeps the closure's again; phase B's client compared only the last read of a call with the final summary, missing an earlier reader that read nothing yet. Measured against step 1: CBOMs identical on Keycloak, Jenkins and WildFly, 4 runs each the same; medians of 4 runs Keycloak 28.5 s (29.5), Jenkins 15.4 s (16.3), WildFly 31.8 s (32.7); Keycloak's questions about callers interpret 14,386 methods instead of 14,169, in 20.6 s over all threads instead of 24.9.
   Reviewed 2026-12-16, fixed after: a method whose returns all give nothing yet was recorded as returning a value that's none, which its readers computed from (it keeps no summary until a return gives a value); a field read as nothing yet kept it for good when the writer waited for stored nothing, e.g. failing first (its readers are interpreted again); work on a site failing left other questions waiting for good (they fail too); the cap on interpretations counted anew for each batch of messages (it counts over an analysis, since `analyze` or `ask` with new questions). Question ids aren't used again, a closed question's bit staying in the units and summaries it reached, so bit sets grow with the questions asked: 131 on Jenkins, 548 on Keycloak, 772 on WildFly, 13 words at most; bits relative to the lowest open question would keep them short if runs ask far more.
   Known gap, measured 2026-12-16: a question reaches the writers of a field before any is interpreted (`JarModels.fieldWriters`), but of a map's or array's entries only those interpreted already (`Analyzer` keeps the units that wrote each heap key), since which object a `Map.put` or an array store writes is known only by interpreting it; a writer interpreted after a question was answered changes what the question read, late. On Keycloak, Jenkins and WildFly no map entry changes late; array entries do, 6, 1 and 20 to 21 times of 1,801, 426 and 2,504 changes to entries something had read, all marked leaked by a later writer (stream and encoding buffers in BouncyCastle, Santuario and WSS4J), and none of those changes reaches a summary or field published to a question already answered, or a method result `Callers` was already given. Closing it would have entries wait for the methods the object can reach (readers of the fields it's stored in, methods it's passed to, callers it's returned to), the escape of step 4. Waiting for the summaries an earlier round waited for again, rather than reading them without a question, keeps the window to what lands after an analysis's last wait; it costs no measurable time (medians of 3: Jenkins 15.05 s against 15.23 s, Keycloak 29.23 s against 28.76 s, WildFly 32.31 s against 31.52 s).
   Releasing what only settling needs, measured 2026-12-16: once a JAR's analysis has settled, `Analyzer.releaseFixpoint` drops the worklist, the reads, the versions and the heap's snapshots, keeping results, summaries and what specializing needs; it's final, an analysis or question after it throwing rather than settling again from empty state. Peak RSS doesn't show it, varying by up to 1.6 GB between runs of one build as the JVM grows its heap; the largest heap left after a collection does, two runs each with and without the release: Jenkins 1,449 and 1,599 MB against 1,548 and 1,699, Keycloak 3,182 and 3,490 against 3,440 and 3,700, WildFly 3,443 and 3,779 against 4,341 and 4,527, the CBOMs identical. Medians of 4 against `analyzer-worklist`: Jenkins 15.26 s against 15.47 s, Keycloak 29.95 s against 29.54 s, WildFly 33.28 s against 31.95 s. The WildFly second came with reporting causes lost in another artifact at the call, through `via` (timed at each step of the branch, 4 runs each: 30.27 s before, 31.28 s after), spent in the chain of `Comparator`s ordering causes, which `via` made a link longer; `Unknown.compareTo` written out, the same order, measured 2026-12-17, medians of 4: Jenkins 14.15 s against 15.00 s before `via` and 15.36 s with it, Keycloak 27.41 s against 28.62 s and 29.73 s, WildFly 29.88 s against 31.37 s and 33.22 s, the CBOMs identical.
3. **Deterministic caps**, if step 2's measurements show a cap reached where order matters.
   *Not needed, measured 2026-12-16.* The caps on values choose deterministically already: constants past `MAX_CONSTS` become too many, which absorbs whatever came first; causes and stored parameters keep the first in their order, whatever order values merge in (`AVal.causes`, `AVal.union`); parameters are capped by index; combinations past `MAX_COMBINATIONS` aren't evaluated. The one cap where order can matter is `MAX_INTERPRETATIONS`, the 20 interpretations of a method in one analysis: it isn't reached in Keycloak's, Jenkins's or WildFly's runs, nor interpreting the 670 WildFly JARs whole. The 2 WildFly answers asked alone that differ from the whole JAR's, by a cause only, aren't a cap's order: the closure reaches other methods than the whole JAR, giving other causes. To take up if the cap is reached: a unit stopped there could be reported per run.
4. **Places per object**, with effects on parameters and escape per object, measured on the sites where fields merge values today, and on how many reads on known objects take stores of unknown origin.
   *Not taken, measured 2026-12-16.* Measured before building, with a scratch build giving an upper bound: a constant stored into a field of `this` became a stored parameter of the storing method, so the machinery resolving stored parameters per object chose it per object, through the receiver at each call (`Heap.onCall`) and the calls on objects of known sites (`ObjectCalls`); an object whose calls here don't reach a storing method didn't take its stores, and escape was ignored, which can only narrow more than step 4 would. A receiver nothing analyzed passes kept every store, as one of unknown origin would. Checked on a case: two objects of one class, one given `SHA-256` by its constructor, the other `MD5` by another constructor and `SHA-1` by a method; today both reads, direct and through a getter, report all three, the scratch build only `SHA-256`. On the benchmarks it tracked 6,951 stores of constants per object in Keycloak, 1,702 in Jenkins and 8,228 in WildFly, and an object left out another's stores 214, 156 and 120 times, yet the CBOMs are identical to step 2's, entry by entry: the values left out aren't at reported sites, or the reported value is precise already (`SSLContextBuilder` left out `SSL` for `SSLContexts.custom()`'s object, where only `TLS` is reported). Not covered by it, objects kept in fields of other objects, which effects on parameters would follow: in the same case, a read through such a field reports `unknown`, today and in the scratch build. The reported values a field read leaves unknown or open are few, Keycloak 17, Jenkins 7, WildFly 70, and none would be resolved by objects per place: provider classes the JDK creates from registrations (Bouncy Castle's `DES$KeyFactory.algName`, provider resolution's), fields set from configuration at runtime (jgroups' `ASYM_ENCRYPT.sym_algorithm`), and WildFly's 54 in bcpg's secret key encryptors, an `int` nothing analyzed sets, which a switch maps to all ten ciphers (chosen at runtime, task 2b's). As the roadmap's *What widens values* found, what fields merge is mostly chosen at runtime. To take up when an application shows values merged across objects of one class at a reported site; the case above is the test to start from.
5. **Overwriting stores within a method**, if step 4 leaves defaults reported next to the values replacing them.
   *Not taken, 2026-12-16.* It replaces an object's field, so it needs step 4's places per object, not taken. The defaults seen in the measurements are conditional rather than overwritten: elytron's `PasswordBasedEncryptionUtil.Builder` stores its default key algorithm in `build()` only when none was set.
6. **A value graph per method**, if step 1 shows running units again dominating the time.
   *Not taken, measured 2026-12-16.* Interpreting the 670 WildFly JARs whole takes 1,423,758 interpretations for 967,371 methods: interpretations again are about a third of all, not dominating, and step 2 made the benchmark runs faster than before the worklist. It stays the roadmap's deferred option, for when timings or the precision steps show the interpreter as the limit.

## Decisions

| Decision | Status |
| --- | --- |
| Inputs are places, a field's one value the coarsest | agreed 2026-12-15 |
| Telling instances apart, by places per object, effects on parameters and escape per object, after the worklist | agreed 2026-12-15 as the direction; measured 2026-12-16: no CBOM changes on the benchmarks, not taken |
| Running a unit behind one interface, interpreting today | agreed 2026-12-15 |
| Overwriting stores within a method, after places per object | not taken 2026-12-16, with places per object |
| A value graph per method | measured 2026-12-16: interpretations again are a third of all, not taken |
| A queue per artifact, states on the units | proposed 2026-12-15 |
| How a question waits: a count per question, with bitsets of question ids per unit | agreed 2026-12-15 |
| Caps choosing deterministically | measured 2026-12-16: they do, except interpretations per method, never reached; nothing to change |
| Stored parameters' tags with places per object | moot while step 4 isn't taken |
