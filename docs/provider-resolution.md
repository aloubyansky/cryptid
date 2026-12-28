# Provider resolution

A record of its time: what's still open of it is in the [roadmap](roadmap.md).

A use, `getInstance(name[, provider])`, linked to the registration that serves it, so that a provider's provisions are reported where reached uses resolve to them, and no others. This records the rules, and what's built and measured.

## Which provider serves a use (decided 2026-11-29)

- An explicit provider argument, a name or a `Provider` object: that provider.
- Otherwise the order of the JDK's `java.security`, then the installs the reached code makes: `Security.addProvider` appends, `insertProviderAt` with a constant position inserts. The first provider registering the name serves the use.
- Where reached code sets up conflicting orders, e.g. Keycloak's default crypto appending Bouncy Castle and its FIPS mode inserting BC-FIPS first, or a position isn't constant: every candidate that could serve the name.
- The JDK is the one cryptid runs on. Decided and not built (R4 in the [roadmap](roadmap.md)): `--jdk <version or path>`, a version being the running JDK's and a path an existing JDK home, read and never run; and `--java-security <file>`, overriding the JDK's as `-Djava.security.properties=<file>` does.

## 3.1 Registrations read in the pipeline (2026-11-29)

`bytecode/ProviderRegistrations` is the reader the research test `BcRegistrationsTest` had, moved into the product. The facts given by hand are the JDK's, `Provider.put` registering a key and what `StringBuilder` and `String` do with strings, and one of Bouncy Castle's, its `ASN1ObjectIdentifier`. A key built in a helper from its parameters is evaluated through the helper's callers one at a time, so parameters stay correlated. Chains of callers end where they would repeat; the research test's depth limit of 8 is gone.

Measured with `BcRegistrationsTest`, now over the product's reader: the same as on 2026-11-28, recall 87.6% and precision 99.4% on bcprov 1.86, 87.1% and 98.9% on 1.87, in 5 to 7 s per JAR. `BcSpiBridgeTest` is unchanged too. Recall is the share of the keys the providers themselves register (`BouncyCastleProvider` and `BouncyCastlePQCProvider` loaded from the JAR in a class loader of their own, attribute keys left out) that reading the bytecode finds; precision the share of keys read that the providers register. What's missed is post-quantum and hybrid registrations built from data: composites from iterating a `Set` and looking each up in a `Map`, MQOM from a `String[][]` and reflection.

Known limit: a key concatenated from a parameter with `invokedynamic`, as javac compiles `+` for Java 9 and later, isn't read; the `Analyzer` folds such concatenations for constants only (the backlog's *concatenation recipes*). Bouncy Castle targets Java 8, where `+` is a `StringBuilder` chain, which is read.

## 3.4 The JDK's providers (2026-11-29)

`bytecode/JdkProviders` reads a JDK's providers from its runtime image, never run, in the order its `java.security` lists them. Nothing about them is given by hand:
- **Which classes are providers:** the modules' descriptors (`provides java.security.Provider with ...`), and, for `java.base`, whose built-in providers the JDK loads by name rather than as services, its concrete subclasses of `Provider`.
- **A provider's name:** the constant its constructor passes to `Provider`'s.
- **Its registrations:** its package, read with `ProviderRegistrations`, which also takes the JDK's way of registering, `new Provider.Service(provider, type, algorithm, className, aliases, attributes)` with `putService`, beside `put`.
- **The order:** `conf/security/java.security`, with an override file's properties replacing its own, as `-Djava.security.properties=<file>` does. A listed provider that isn't the JDK's is kept by its class name, to be found among the analyzed artifacts.

Measured with `JdkRegistrationsTest` against the services the same providers register in the test's JVM, JDK 21.0.2: all 12 listed providers resolved; **100% of the services of each**, 336 in all (SunJCE 178, SUN 55, SunEC 42, SunRsaSign 19, SunJSSE 15, XMLDSig 13, the rest smaller); one extra, `MessageDigest.MD4`, which `sun.security.provider.MD4` registers on a private provider of its own in SUN's package (registrations are attributed by package). SunPKCS11 has no services until configured. In 4.4 s, most of it walking `java.base`'s classes for its providers; it depends on the JDK only, so it can be cached by it.

Not yet: aliases, which the JDK gives as lists (`SecurityProviderConstants.getAliases`); the `--jdk` and `--java-security` options; the JDK recorded in the CBOM's metadata; caching.

## 3.3 Uses linked to the providers' classes serving them, first cut (2026-11-29)

Decided: option A, the narrow one. The filter applies to the occurrences the heap abstraction's JDK-callback exception gives, and to no other provision. That exception: a field read on `this` in a method only the JDK calls, e.g. `BaseKeyGenerator.engineGenerateKey` reading `algName`, which nothing analyzed calls since the JCA creates the object from a registration, resolves through every caller of the constructor that stored it, each subclass's `super("HMACSHA256", ...)`, located there. Each such value now carries the class it's chosen in (`Callers.Hit.servedClass`, `Finding.servedClass`), and its occurrences are reported only if a reached use resolves to that class.

What it adds:
- **The uses**: the detector records each root call to a JCA engine class's `getInstance` (`JcaUse`): the service type, the names its algorithm argument may be, chosen in the method and by callers, the provider argument's constants or `?`. Which classes are the JCA's engines is the JDK's contract, a list in code.
- **The scans carry both** (`ArtifactScan.uses`, `served`), and the scan cache keeps them (format 4), so that a run reusing every scan resolves the same.
- **Resolution** (`ProviderResolution`), once the scans are in: the provider artifacts are those containing the classes asked about, their registrations read with `ProviderRegistrations`; a reached use's names are looked up as the JCA does, without regard to case, through aliases, and a `Cipher`'s transformation in the forms the JCA tries; the classes found are the served ones. An occurrence a scan marks is kept if its class is served (`CryptoInventory.Builder.addAssets` with a test). Without entry points, reachability isn't known and nothing is left out.
- **The provider order, first cut**: an explicit provider name of the JDK's rules the analyzed providers out; otherwise every analyzed provider registering the name may serve the use, B's fallback for an order not known. The installs the reached code makes (`addProvider`, `insertProviderAt`) aren't read yet. On Keycloak, whose default crypto appends Bouncy Castle and whose FIPS mode inserts BC-FIPS first, both reached, B gives the same.

Keycloak 26.8.2, against `main`:
- 226 of 652 JCA uses reached; 304 of their 386 names resolve to bcprov 1.86's registrations (2,301 services read). The 82 that don't aren't misses of the reading: names the API wouldn't take, over-approximated from mapping methods (`Mac` with `AES` or `SHA256withRSA`, `Signature` with `HMACSHA256`); names of another vocabulary (`ECDSA-P256-SHA256`, `SHA-512-256` for `SHA-512/256`); `SSLContext` names, which bcprov doesn't serve (BCJSSE or the JDK do); and the `Old…` and `Broken…` PBE names bcprov 1.86 no longer registers.
- **11 of the 181 classes are served; 22 of the 398 occurrences stay, 376 go**, assets 650 to 525. What stays is what Keycloak asks Bouncy Castle for: PBKDF2 with HMAC-SHA-256 and SHA-512 and its 8-bit and UTF-8 variants, scrypt, AES key generation, DES and DESede key factories, and the PBE key factories for 3DES and Twofish.
- Nothing else changed. A run reusing every scan from the cache gives the same CBOM.
- Time: 31 to 33 s instead of 24 to 26: reading bcprov's registrations takes about 6 s. They depend on the JAR only, and are to be cached by its content.

Next: the order the reached code sets up, and with it the JDK's providers serving first where Bouncy Castle is appended; the JDK's aliases; caching the registrations.

## Registrations cached by JAR content (2026-11-29)

`analysis/RegistrationsCache` keeps a JAR's registrations in the work directory, under `registrations/`, keyed by the tool's build and a SHA-256 of the JAR's content, so that any analysis with the same JAR reuses them, whatever its SBOM. A damaged file is read from the JAR again and replaced. Without a work directory they're read each run.

Keycloak 26.8.2: provider resolution takes 0.45 s instead of 6.3 s once bcprov's registrations are kept (689 KB), a fully cached run 13 s instead of 18; the CBOM is the same.

## The order providers serve in (2026-11-29)

The installs the reached code makes are read: a method calling `Security.addProvider` appends a provider, after the JDK's, and one calling `Security.insertProviderAt` inserts one, possibly before them, the JDK's contract (`scan/ProviderInstall`). They're found from the instructions, without interpreting anything, kept in the scans and the scan cache (format 5), and their reachability is their method's.
- **No reached install inserts**: the JDK's providers serve first. A use without a provider argument whose name a JDK provider registers is the JDK's, and no analyzed provider's class serves it. The JDK's registrations are read with `JdkProviders` and kept in the work directory by the JDK's home and version (`RegistrationsCache.jdk`).
- **A reached install inserts**: the order isn't known, since the position isn't read, and every analyzed provider registering a name may serve a use, as before.
- A use with a `Provider` object, or a provider name that isn't the JDK's, isn't affected; a JDK provider's name rules the analyzed providers out.

Keycloak 26.8.2: 5 of its 8 installs are reached, 2 inserting, those of its FIPS mode (`FIPS1402Provider`: BC-FIPS at 1, BCJSSE at 2), so the order isn't known and the CBOM is the same as before, without reading the JDK. `ProviderResolutionTest` covers an application appending only, where the JDK's `PBKDF2WithHmacSHA256` takes the name from Bouncy Castle's.

Not yet: an insert's position, which would tell an insert after the JDK's providers from one before them; the JDK's aliases; `--jdk` and `--java-security`.

## Registrations in an `if`, and names of services (2026-11-30)

**Tests on parameters.** Bouncy Castle's `RSA$Mappings.addPSSSignature(provider, digest, mgf, className)` registers the `…WITHRSASSA-PSS` aliases only `if (mgf.equals("MGF1"))`, and is called with `MGF1`, `SHAKE128` and `SHAKE256`. Read without the test, every such alias pointed at all three services. With `Analyzer.recordGuards()`, each call site records the `String.equals` tests it is reached through with one result only: the calls no longer reached from the method's entry once that result's edge is cut (`CallSite.guards`). `ProviderRegistrations` evaluates a registration's tests with the values of the callers bound, at the `put` and at each caller's call on the way, and drops the callers whose known values give the other result. A test it can't evaluate keeps the registration. On bcprov 1.80 the ambiguous aliases go from 24 to 0, with recall unchanged (90.8%).

**Names of services.** The mappers don't read some names providers register, e.g. Bouncy Castle's `SHA256withRSAandMGF1` and `SHA256WithRSAEncryption`, which Keycloak and Netty use. Until now a table kept by hand in the specs, `bc-signature-aliases`, mapped 13 of them to names the mappers read. It's gone. A spec value now says `registered: Signature`. A name for it that the model doesn't read is replaced by the first other name of the same service, as the providers register it, that the model does read (`scan/ServiceNames`, the detector's `registered`). The service's own name comes first, then its aliases, without OIDs. A name stays as it is when no provider registers it or when it stands for different services.
- **What "read" means:** the context's translator turns the name into a node of its own kind, not the generic `Algorithm` or `Unknown` it falls back to (`CryptoAssetModeler.understood`). `SHA256WITHRSASSA-PSS` is RSA-PSS with SHA-256; `SHA256withRSAandMGF1` is only a name.
- **Which providers:** the JDK's, and those in the artifacts with a `java.security.Provider` subclass, read before detection, in parallel, and kept in the work directory as before. Provider resolution reuses them. The names so depend on the SBOM, as at runtime: `SHA256withRSAandMGF1` is a name only where a provider registers it.

**Reading only what registering needs** (2026-11-30, performance step 1). A JAR's or a JDK package's registrations are read by interpreting the methods calling `Provider.put` or creating a `Provider.Service`, their callers, transitively, by name and descriptor (`Analyzer.withCallers`), and the `closure` of what their values depend on, e.g. the static initializers of OIDs, not every method. The registrations are the same, compared on the 9 Keycloak JARs registering something and on the JDK's 12 providers. bcprov 1.86's take 0.95 s instead of 6.6, mysql-connector's 0.28 s instead of 3.7, the JDK's 2.6 s instead of 4.5, read while the artifacts' are. On Keycloak, reading the 20 artifacts' and the JDK's registrations on a first run takes 2.7 s instead of 11.8, and the run 36 s instead of 44.

Keycloak 26.8.2: the CBOM is the same as with the table, with the 19 occurrences it named, e.g. RSA-PSS with SHA-256 for Keycloak's PS256, without the table. 20 artifacts have providers. A first run reads their registrations in 11.8 s, 8.2 of it bcprov's, which provider resolution read anyway: 43 s instead of 36. Once they're kept, 0.12 s, and the run takes 32 s.
