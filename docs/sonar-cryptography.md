# sonar-cryptography: why we replace it, and its limitations

cryptid started from [sonar-cryptography](https://github.com/cbomkit/sonar-cryptography) (1.7.0, Apache-2.0) and still uses part of it. This page records why we mean to replace it, what limits us as we find it, and how to keep it from shaping cryptid's design meanwhile. The steps of replacing it are in the [roadmap](roadmap.md#the-shape-of-the-code).

## Why replace it

- **It answers another question.** It reports crypto calls in source files, one syntax tree at a time. cryptid reports what a program's bytecode uses, across JARs, with what reaches it and who provides it. Relations between objects, reachability, providers and open values have no place in its model.
- **We correct its results from outside.** Most corrections put back what cryptid knew and a stage of sonar-cryptography couldn't take: the API's kind, which key, where a value was chosen.
- **It's hard to depend on.** Its modules aren't on Maven Central, so building cryptid needs a local build of it, which compiles against SonarSource's analyzers (SSALv1, which must not be added to cryptid). Its translators are declared with sonar-java types and are loaded through reflection.

It has been valuable: the first API specs, and the knowledge of what algorithm names mean, came from it. We replace its shapes, and keep the knowledge we've checked.

## What we still use

| Part | For | Confined to |
| --- | --- | --- |
| Value factories and contexts (`engine`, `java`) | turning a spec's argument into a value to translate | `cryptid.model` |
| Context translators and name mappers (`java`, `mapper`) | turning `AES/GCM/NoPadding` into an algorithm, mode and padding | `cryptid.model` |
| Reorganizer rules (`java`, `mapper`) | moving nodes to where the output expects them | `cryptid.model` |
| Enricher | OIDs and functions | `cryptid.model` |
| Detection rules | the reference the specs are checked against | tests |

`PackageBoundariesTest` fails if a class outside `cryptid.model` imports its types. It can't see its *ideas*, which is what the [design rules](#keeping-it-out-of-our-design) are for.

## Limitations

Add a row when one is found, with its evidence. *Works around*: what cryptid does today.

### The model

| Limitation | Effect | Works around | Found |
| --- | --- | --- | --- |
| A node holds one child of each kind | an algorithm can't have two keys, IVs or parameters: the others are merged, replaced, or put in a copy of the parent | our own graph of objects; only one algorithm at a time is given to the translators | 2026-12-27, [design modelling 3.6](design-modelling.md) |
| Nodes have no identity | two objects of one name can't be told apart | our own graph: an object is where it is created | 2026-12-27 |
| A key from a `KeyContext` has no type | a key pair is written as one secret key | the specs' `keys`; keys are stated by our own code | 2026-12-02 |
| A node's place is file, line and keywords | no artifact, enclosing method, marks or causes | places are those of our own events; nodes have none | 2026-12-13 |
| No node for certificates, key stores, Argon2, bcrypt, or an IV of unknown length | not reported, or as something else | `OwnModels` for Argon2, bcrypt and random generators, `StatedAssets` for IVs and key stores; certificates open | 2026-11-09 on |
| Classes of the wrong kind: `Poly1305` a digest, `LMS` a digest | wrong primitive | none | roadmap |

### Names and translation

| Limitation | Effect | Works around | Found |
| --- | --- | --- | --- |
| An unknown name gives nothing, or an algorithm of the mapper's kind under the raw name | algorithms vanish silently (`RIPEMD160`, `WHIRLPOOL`, `HMACRIPEMD160` in Keycloak), or `Argon2BytesGenerator` is a digest | the specs' `model` and `aliases`, providers' registered names; the rest lost | 2026-11-09, 2026-12-27 |
| Translators don't use the kind the API implies | DH from `KeyAgreement` is public-key encryption | `CryptoAssetModeler.ofApi`, setting a private field through reflection | roadmap |
| A cipher suite's digest is put under its authentication algorithm | `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` says RSA signs with SHA-256, where the digest derives keys and the signature's is negotiated | `TranslatedAlgorithms.cipherSuite` lifts it to the suite; CBOMs of scans still have it | 2026-12-27 |
| The parameter set of ML-KEM or ML-DSA gives a parameter set only, not the algorithm | `MLKEMParameters.ml_kem_1024` names nothing by itself | `TranslatedAlgorithms` makes the algorithm of the set's name | 2026-12-28 |
| An `EC` algorithm given a curve keeps the name `EC` | `EC-secp384r1` is named only where the node is made of the curve itself, so the name depends on how the tree was built | `TranslatedAlgorithms.describe` names it by the curve | 2026-12-27 |
| A cipher suite's `ECDHE` becomes `ECDH` | that the exchange is ephemeral, which gives forward secrecy, is only in the suite's name | none | 2026-12-27 |
| A cipher suite it doesn't know is a suite without algorithms, and Java's `SSL_` names aren't known | nothing says it's unknown | `TranslatedAlgorithms.cipherSuite` asks its table, with `TLS_` for `SSL_` | 2026-12-27 |
| A name is accepted under any API | `Signature.getInstance("HmacSHA256")` gives a MAC | `CryptoAssetModeler.fitsApi` | before 2026-12-27 |
| A `Mac`'s name is looked up among those of MACs only, so another kind's is merely unknown | `SHA256withRSA` is a MAC of unknown name: about 50 such on Keycloak and on WildFly | `TranslatedAlgorithms` asks the providers' registrations first | 2026-12-27 |
| Two rules match one `KMAC` constructor, one of them listing it with the digests | `KMAC128` is both a digest and a MAC | `StatedAssets` prefers the spec of the call's own signature | 2026-12-27 |
| The rule for `Mac.getInstance` with a `Provider` names a method that doesn't exist, taking a provider's name too | a MAC made with a provider isn't found: xmlsec's HMAC signatures, Bouncy Castle's helpers | the spec has the real one; `ApiCreatesTest` checks that each specified method exists | 2026-12-29 |
| `SecureRandom` is always `NativePRNG` | wrong on other platforms | a node of our own | 2026-12-05 |

### Assembling, reorganizing, enriching

| Limitation | Effect | Works around | Found |
| --- | --- | --- | --- |
| The result depends on the order children are attached in | `setParameter` before `verify` gave three assets for one signature | the specs list `next` calls in the rules' order | 2026-11-09 |
| Children are in maps ordered by identity hash | results differed between runs | children walked by kind name | 2026-12-05 |
| Some rules match their own result: moving nodes from under `Sign`, `Encrypt` or `Decrypt` | applied 1,023 times over in some findings (about 110 on Jenkins, Keycloak and WildFly together), where a `Sign` has nothing left to move | none | 2026-12-27 |
| The reorganizer skips a rule for a node equal to the last it applied it to, and name and place make nodes equal | parts at one place aren't merged: padding over a mode over an engine isn't one algorithm | `TranslatedAlgorithms` gives each node a place of its own | 2026-12-27 |
| Rules exist that its Java list leaves out: signatures, key agreement and OAEP under a private key | a rule's class says nothing about whether it runs | none needed | 2026-12-27 |
| The enricher states default key sizes as found | `AES-128` where nothing says 128 | `withoutAssumedSizes` | 2026-12-02 |
| Assets merged by name | `AES-128` took another finding's `sign` | our own merging by content between findings; within one, still by name | 2026-11-09 |
| Translators aren't thread-safe | one set for each thread | `ThreadLocal` in `BytecodeScanner` | design modelling 3.6 |

### The rules the specs came from

| Limitation | Effect | Works around | Found |
| --- | --- | --- | --- |
| Some lengths in bytes are read as bits | `AES-16` for AES-128 | specs' `correction` | 2026-11-09 |
| APIs missing: `SecureRandom` creation, key stores (specified since), certificates, Bouncy Castle FIPS | not reported | our own specs, partly | [coverage gaps](coverage-gaps.md) |
| A context mixes kinds of objects: `KeyContext` covers factories, generators, derivations, KEMs, curves | a context doesn't say what a call creates | the specs' own `creates` (D11) | 2026-12-27 |
| Every rule accepting a call reports it, also a superclass's or one for any signature | `new CAST6Engine()` is also CAST5, as it extends `CAST5Engine`; `KMAC` is also a digest | `CryptoApiMatcher` takes the most specific spec | comparing the graph with the trees, 2026-12-28 |

## Keeping it out of our design

1. **Start from the code, the Java APIs and CycloneDX.** A design is argued from what the program does and what a CBOM should say, never from what a translator accepts.
2. **Our types outside, theirs behind one door.** `cryptid.model` takes our types and gives back our types. Replacing sonar-cryptography must mean a new implementation behind it, and no change elsewhere.
3. **Lose nothing for its sake.** What it can't hold stays in our objects, and is reported even if it can't be translated.
4. **Workarounds stay behind the door**, with a row above. If one needs a change to specs, detection or the inventory, that's a design question to raise.
5. **Its output isn't the reference.** The [reference CBOM](reference-cbom.md) and the code are. Differing from it is fine when explained.
6. **Ask of each proposal:** would we do it this way without sonar-cryptography? If not, say so in the proposal.

## Where it still shapes cryptid

Its types are confined, but these came from it. Each needs replacing or a reason of its own:

| Where | What | Then |
| --- | --- | --- |
| Specs | `context`, value `factory` names, the order of `next`, and tables of names "the translators read" | say in our terms what an argument means; what a call creates is said since 2026-12-27 (`creates`) |
| Detection | one event for all calls of an API on an object | one event per call (D8) |
| Detection | a finding for each combination of values, up to 16, partly because "translation would keep one of them" | one finding, its objects holding their alternatives (D12, decided) |
| Detection | `registered` asks the translators whether they know a name | our own knowledge of names |
| Detection | signatures in sonar-java's format in locations | a format of our own |
| Results | names such as `secret-key`, and an algorithm's name with its key's size in it | decide by CycloneDX's conventions |
