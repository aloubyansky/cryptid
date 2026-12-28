# Precision set aside

What cryptid could say more precisely and doesn't yet, each decided or found on the way and put off for a reason. It's the one list of these: a decision that accepts less precision adds a row here, and a row goes only when it's done, with the result noted in the log below. Other work, e.g. APIs without specs, is in the [detection backlog](roadmap.md#detection-backlog).

A row says what is lost with an example from a real application, and what it takes. *Pinned by* names a test that shows the gap: a disabled one states the precise result and is enabled when it's done; another expects today's result and fails when that changes.

What a run leaves out for P1 and for names an API rejects is counted in its log: `Left out in this run: …`.

| # | What's lost | Example | What it takes | Pinned by |
| --- | --- | --- | --- | --- |
| P1 | Which size goes with which name (D18). An object with several names, or what a generator initialized again makes, is given no size. One with a single name is given all its sizes, **also wrong ones**, set for another name in a finding of its own | Without a size: Elytron's `SelfSignedX509CertificateAndSigningKey:367`, `DSA` on WildFly. Wrong: `DSA-256` there on Keycloak, `RSA-256` at Elytron's `CredentialStoreCommand:617` and `:894`, 256 being meant for `EC`; `DESede128-CBC` and `DESede256-CBC` at Bouncy Castle's `OpenSSHPrivateKeyUtil`, where the trees gave `DESede-CBC` | Pairing values chosen together: a value records the parameters that select it (`AVal.selectors`), the finding ignores them; for branches, which branch set it. First of this list, as it's the one giving wrong results | `StatedAssetsTest.sizesArePairedWithTheNamesChosenWithThem` (disabled) |
| P3 | Whether an array's elements are all used or one of them is | `setEnabledProtocols` with TLS 1.2 and 1.3 is as code choosing one of the two | Options that hold several values; the elements told from a choice by where they're stored | |
| P4 | Lengths of arrays | `new SecretKeySpec(new byte[32], "AES")` has no size; IVs and salts likewise | Following an array's length as a value | `StatedAssetsTest.aKeyOfAnArraysLength` (disabled) |
| P5 | A lookup by what a method's callers pass isn't followed up to them: all the table's rows are given, though a caller may pass a constant; a map in another artifact's static field, looked up directly, gives only its cause | A helper `algorithm(String id)` over a constant table, called with constants | Resolving a pending key at each caller | |
| P6 | Objects aren't followed into other artifacts, and of several routes a value comes down only the first is | A helper in another JAR setting a generator's size: `AES` instead of `AES-192` | Detection asking the program for a method's interpretation, whatever its artifact | |
| P7 | Which use is which, where the inventory merges them (D9) | A cipher at two places with a key each depends on both keys at both | Dependencies for each occurrence | |
| P8 | Why a finding gave no asset (D10) | An API known, its object not | Reasons kept to the inventory | |
| P9 | The place of a value that isn't the algorithm's name | Keycloak's `EphemeralKey:44` chooses the curve `secp256r1`: `EC-secp256r1` is reported at `KeyUtils:88`, which names `EC` | More than one place for an asset, each saying what is chosen there | |
| P10 | A shared creator's sizes are those of the callers that say one | `AESEngine.newInstance` is `AES-128` for Frodo's caller, other callers' keys being unknown | An unknown size as an alternative among known ones | |
| P11 | An ephemeral key agreement | `ECDHE` in a cipher suite is `ECDH` | IANA's list of suites instead of sonar-cryptography's | |
| P12 | Protocols and suites set on `SSLSocket`, `SSLEngine` and `SSLParameters` | only `SSLServerSocket`'s suites are seen | Specs | |
| P13 | `KMAC`'s copy constructor is a hash | `new KMAC(other)` | Its spec's context corrected, two test baselines | |
| P14 | What isn't cryptography, or is only possible | Bouncy Castle's `NullDigest` is `unknown` in about 20 places; cryptacular's every cipher with every mode | A spec saying it's none; for cryptacular nothing is wrong, only much | |
| P15 | Values from configuration | Keycloak's default signature algorithm | A source of values besides code | |
| P16 | The object a getter returns that could be overridden, whether or not anything overrides it | CXF's WS-Security suites from WSS4J's `AlgorithmSuite.getAlgorithmSuiteType()`: 20 occurrences on WildFly are `unknown` | The class table of the whole program telling that nothing overrides a method | `PackagingTest.rowFromAGetterThatCouldBeOverridden` (disabled) |

## Log

- 2026-12-28: the list made, from the design document's and the decisions' scattered notes, when the scans switched to the graph.
- 2026-12-28: P2 done, the rows of a table looked up by a key known at run time only are alternatives of one finding (D17). CXF's suites, its example, stay `unknown` for another reason, now P16.
