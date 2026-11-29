# Provider resolution

Roadmap step 3, 3b's approach 5: a use, `getInstance(name[, provider])`, linked to the registration that serves it, so that a provider's provisions are reported where reached uses resolve to them, and no others. Decided rules are in the roadmap's step 3; this records what's built and measured.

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
