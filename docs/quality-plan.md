# Knowing how good the CBOM is

A research plan, proposed 2026-12-28, for review. It decides nothing about how cryptid finds cryptography: it says how we learn what's worth improving. Its place in the order of work is in the [roadmap](roadmap.md).

## The goal it serves

Agreed 2026-12-28:

> For the cryptography an application can reach, the CBOM is complete and correct, and says so when it can't know.

## Why now

Improvements were chosen from examples found on the way, and judged by comparing one version's CBOM with the next. That says what changed, not whether it's better. At `845093d`:

| | Jenkins | Keycloak | WildFly |
| --- | ---: | ---: | ---: |
| Occurrences | 935 | 5,365 | 6,672 |
| in Bouncy Castle itself | 542 | 2,967 | 3,709 |
| reached by the application | 80 | 1,141 | 543 |
| reached, but `unknown` | 1 | 70 | 99 |

- Most of what the totals count isn't reached. Giving a table lookup's rows (D17) made it 56 occurrences more on Jenkins and 306 on WildFly, and not one more reached. On Keycloak it was 261 more reached, nearly all xmlsec's `JCEMapper` rows, and nothing says how many of those are used.
- The [reference CBOM](reference-cbom.md) scores Keycloak's own JARs only: 273 sites, recall 88.8%, precision 97.3%. It doesn't score dependencies or parameters such as key sizes. Reachability is scored since the recording, where it shows a line running ([below](#the-reference-updated-from-the-recording)).
- Jenkins and WildFly have no reference at all.

So a change in a dependency, where most recent work was, can't move any score.

## What we want to know

For each application, over reached uses:

1. **Missed**: used, and not in the CBOM.
2. **Wrong**: reported with a name, parameter or relation it doesn't have.
3. **Unproven**: possible as far as the code says, but not seen used, e.g. a table's rows. Not an error, but its size matters to a reader.
4. **`unknown`**, split into what the bytecode does say and we don't follow, and what it can't say: configuration, or data from a request or a file.
5. **Reachability**: uses said not to be reached that are, and the other way round.

## Check A: record what an application really asks for

The JDK records each request for a security service as a Flight Recorder event, `jdk.SecurityProviderService`, with the service's type, the algorithm, the provider and the stack. The application isn't changed.

Tried on a small program with JDK 21: `Cipher.getInstance("AES/GCM/NoPadding")` gives `Cipher`, `AES/GCM/NoPadding`, `SunJCE` and the calling line.

**Matching.** The frame that called the JCA, or a caller further up the stack, since the CBOM reports a value where it's chosen, is looked up in the CBOM by class and line. A recorded request then is:

- found, with the right name;
- found, but `unknown` or with other names only;
- missed;
- found, but marked not reached, which proves the mark wrong.

**What it can't show:**

- anything the run didn't exercise, so it proves misses and never false findings;
- key sizes, `SecretKeySpec`, IVs, and requests that failed: they have no event;
- Bouncy Castle called directly rather than through the JCA;
- which requests are the application's, by itself: the JDK makes its own, e.g. when it verifies signed JARs, and one call can give several events. Requests without a frame of an analyzed JAR are left out and counted.

**Runs.** Keycloak 26.8.2 from its release ZIP, first: start-up, an admin's login, a realm created, and tokens signed with each family of algorithms. What each scenario did is recorded with the result, since the result depends on it. Jenkins second, from its WAR. WildFly third, if the first two were worth it.

### Keycloak, recorded 2026-12-28

Keycloak 26.8.2 on JDK 21.0.2 through 26 scenarios, all of which passed: start-up, administration, tokens signed, verified, introspected and refreshed with 13 algorithms, client authentication, SAML responses signed and encrypted, a request over TLS. Matched with the CBOM as of `845093d`.

```
tools/measure/record-keycloak.py <unpacked keycloak> <output> <JDK home>
jfr print --json --stack-depth 512 --events jdk.SecurityProviderService <output>/recording.jfr > events.json
tools/measure/match-recording.py events.json <cbom.json> --all
```

Of 6,540 requests, 2,495 were made by the JDK itself on the way, e.g. verifying signed JARs. The other 4,045 are 83 distinct ones, by service, name and calling line:

| Outcome | Requests |
| --- | --- |
| Found, by name and at a place on the stack | 55 |
| Found by hand: chosen at a place no longer on the stack | 4 |
| Found, but marked not reached | 3 |
| A service the CBOM has no assets for | 22 |
| Missed, among the services covered | 0 |

One request counts twice: `SHA-384` at `HashUtils:59` is found on some stacks, by hand on others.

- **By hand:** `HashUtils:59`'s digests are chosen in `SHA256HashProviderFactory:36` and its siblings, which have returned by then; `SHA256WithRSAEncryption` is chosen at `BCCertificateUtilsProvider:200` and used at line 220. The CBOM has them there, reached.
- **Wrongly not reached:** `MD5` at `MD5Util:55` (Liquibase's checksums), `TLS` in the initializer of Vert.x's `DefaultJDKCipherSuite`, the random generator at `MigrationModelAdapter:90`. All three run at start-up; the cause is [below](#why-start-up-isnt-reached).
- **Not covered:** 8 requests for a `KeyStore` (reported since 2026-12-29), 5 for a `CertificateFactory`, 4 each for a `KeyManagerFactory` and a `TrustManagerFactory`, 1 for an `XMLSignatureFactory`. Only key stores were decided to be reported.
- **Missed, and in the reference neither: SAML's XML signatures.** `XMLSignatureUtil` names the signature and the digest in `XMLSignatureFactory.newSignatureMethod` and `newDigestMethod`, `javax.xml.crypto.dsig`, which has no spec (A6 in the roadmap). The JDK then makes the requests itself, `SHA256withRSA` and `SHA-256` at line 804, so they were counted above as the JDK's own, and the 0 is of direct requests only. The signing algorithms themselves are in the CBOM, at `SignatureAlgorithm:29-34`, as the same constants name them for `Signature.getInstance`; what's missing is that they sign XML too, the documents' own digests, and the verifying of signatures in whatever algorithm a document names. The JDK's other requests are gone through [below](#requests-the-jdk-made-itself).

**What this doesn't show**, besides the limits above:

- Little was exercised: about 98 of the 1,045 reached occurrences outside Bouncy Castle are at a place seen on a stack. Identity brokering, WebAuthn, LDAP, X.509 logins, verifiable credentials, key stores as key providers and FIPS mode weren't run.
- Bouncy Castle keeps the services it has looked up, so only the first request for each of its algorithms is recorded, wherever later ones come from.
- For a transformation without a service of its own the event has the plain algorithm: `AES`, where the code asked for `AES/CBC/ISO10126Padding`. The mode isn't checked then.
- Names are compared, not parameters: `SHA256withRSAandMGF1` counts as found at `RSA-PSS`, whatever its digest.

### Requests the JDK made itself

The 2,495 requests come from 29 methods of the JDK that the application called. `match-recording.py` lists them. Most belong to a use that is reported already, or choose nothing: handshakes and keys of an `SSLContext`, the digest inside a `Signature` or `Mac`, curves of an EC key, keys read from certificates, signed JARs verified on loading. The others are uses the CBOM doesn't have, by an API that takes no algorithm's name:

| Use | Recorded at | Reached calls: Jenkins | Keycloak | WildFly |
| --- | --- | ---: | ---: | ---: |
| A certificate's or CRL's signature verified: `X509Certificate.verify`, `X509CRL.verify`, `CertPathValidator.validate`, `CertPathBuilder.build` (reported since 2026-12-29) | `CertificateUtils:100` | 1 | 14 | 3 |
| XML signatures (A6) | `XMLSignatureUtil:804` | 0 | 4 | 3 |
| TLS with the JDK's defaults: `SSLContext.getDefault`, `SSLSocketFactory.getDefault`, `HttpClient` (A5) | | 0 | 4 | 15 |
| TLS by an `https` URL: `URL.openConnection`, `openStream` (A8) | Liquibase, `https://config.liquibase.com` | 54 | 57 | 105 |
| Random UUIDs: `UUID.randomUUID` (A9) | Hibernate | 6 | 42 | 42 |
| Key stores' own encryption and MAC | `KeystoreUtil:118` | not counted | | |

The calls were counted in the bytecode of all JARs, reached as the CBOM's walk has it, without `keycloak-admin-cli`'s copies and without Netty's `LazyX509Certificate`, which only passes the call on. For URLs it's an upper bound: most take the URL from elsewhere, which may be a file's or a JAR's.

- **The reference missed certificates too.** 11 of the 14 are in Keycloak's own code: `CertificateValidator:782` and `:803`, `X509TrustMaterial:58`, `CertificateUtils:100`, `X509CertificateChainValidator:83` and `:132`, `BCOCSPProvider:318`, `CRLUtils:79` and `:110`, `JavaKeystoreKeyProviderFactory:187`, `NginxProxySslClientCertificateLookup:190`. Its [candidates](reference-cbom.md#how-entries-are-made) left out the certificates' classes. The algorithm is the certificate's, so a correct CBOM has a signature verified, `unknown`, as the reference has for OCSP responses. Since 2026-12-29 it has these 11, `BCFIPSOCSPProvider:317`, which the walk doesn't reach, and the 3 copies in `keycloak-admin-cli`: all 15 are missed.
- **The recording had Keycloak connect to Liquibase's server** at start-up: `GET https://config.liquibase.com/analytics.yaml`, for its analytics' configuration. It stays in recordings, as it's TLS a running Keycloak does. The handshake completed with TLS 1.3, AES-GCM with SHA-384 and keys agreed by XDH; the server's certificate chain was verified. The other algorithms requested there, down to `MD5withRSA`, are the JDK checking which ones it has, not used. It's the reference's first entry of a dependency, missed (A8).

### Why start-up isn't reached

Reported since 2026-12-29: the generated JAR that ships is analyzed as the SBOM's component, its `Application.doStart` is an entry point, and the classes Quarkus changed are analyzed in place of the originals. 713 of the 954 methods are reached, and 32 occurrences more, with the three, and the trust store loaded at start-up (`FileTruststoreProviderFactory:105`). What follows is how it was before.

The stacks name 954 application methods that ran, so the walk should reach them. It reaches 520; 34 aren't in what's analyzed; 400 are, and aren't reached.

Quarkus starts an application from code generated at build time, `lib/quarkus/generated-bytecode.jar`: it calls the extensions' recorders, creates the beans and notifies their observers. cryptid doesn't read that file, with `--distribution` neither. So `KeycloakRecorder` isn't called, no `QuarkusKeycloakSessionFactory` is created, and what follows from it isn't reached.

Tried in a scratch copy, the changes one at a time and together:

| | Of the 954, reached | Reached occurrences outside Bouncy Castle | The three |
| --- | --- | --- | --- |
| Today | 520 | 1,045 | none |
| `@ApplicationPath` classes as beans, as Quarkus has them | 539 | 1,045 | none |
| And picocli's `@Command` classes as instantiated | 555 | 1,053 | none |
| What the generated start-up code calls, as entry points | 680 | 1,058 | all |
| All of these | 708 | 1,066 | all |

- Nothing that was reached is lost. 15 distinct uses are new, e.g. `RSA` and `EC` keys read by Vert.x's `KeyStoreHelper` and `SHA-256` at `CachingEmbeddedMetadataProvider:79`.
- Of the 212 still not reached with all of these, 193 are Bouncy Castle's, most of them provider classes the JCA creates by reflection (R1 in the [roadmap](roadmap.md)). The other 19 are mostly Netty's, Vert.x's and Quarkus' own plumbing.
- The generated code's calls were listed with `javap` for the trial. The fix is to analyze the file itself, as it's part of what ships.

### The reference, updated from the recording

Every direct request for a covered service in Keycloak's code had an entry, with the name recorded. Two changes, each from evidence and never from cryptid's output:

- **XML signatures:** three entries for `XMLSignatureUtil`, from its source. Verifying, two expected assets, isn't reported: recall is 88.3%, 293 of 332, from 88.8%. The signing algorithms are counted at `SignatureAlgorithm:87` already. The signed documents' digests wait for A6: the signatures' own digests are reported at the same lines and would be taken for them.
- **Reached:** 41 entries and 8 callers whose line is on a recorded stack say `reached: true`; `keycloak-admin-cli`'s copies of the same classes don't, as the server doesn't run them. The CBOM marks 28 of the 29 such sites it reports, all but `MigrationModelAdapter:90` (R5). Nothing is marked not reached from a recording, which can't show that.

## Check B: review a sample of what is reached

The recording can't find false findings, and sees no parameters. A review can.

- **Which sites.** Every reached site in Jenkins, which has 80 reached occurrences, and 100 in Keycloak's dependencies, drawn at random by artifact. A sample of 100 gives a share to within about 10 points.
- **Where they come from.** The calls to crypto APIs in the JARs, listed by a version of `src/test/scripts/CryptoCallSites.java` that takes any artifact, and not from the CBOM, which can't show what it lacks.
- **How they're judged.** From bytecode, and source where it's published, *before* looking at what cryptid reports. The entry says what a correct CBOM has, with sizes, and whether the site is reached and by what path.
- **Who checks.** The same author writes cryptid and the entries, so a part of them, picked at random, is for the user to check.

Entries take the reference CBOM's format and are scored by the same test, which starts to score parameters and reachability. Its scope then says "dependencies, a sample", with a score of its own, so that Keycloak's 88.8% stays comparable.

### Jenkins, reviewed 2026-12-29

The reviewed uses are in `src/test/resources/reference/jenkins-2.580.3.yaml`: 81 places in Jenkins' code and its libraries that a running Jenkins reaches, with 86 assets. They were judged from the published source and the bytecode's calls before the CBOM was opened. One was corrected after: `UsageStatistics:208`, where the value is chosen, not the method it's passed to. `JenkinsEndToEndIT` scores them.

| | Jenkins |
| --- | --- |
| Assets found | 76 of 86, 88.4% |
| Exact names, of those found | 74 of 76 |
| Places marked reached, of those found | 58 of 71 |
| Sizes stated, of those the code fixes | 9 of 19 |
| Occurrences marked reached that aren't uses of their own | 5 of 80 |

The errors by cause, in places affected:

| Cause | Places | Which |
| --- | --- | --- |
| Reachability | 13 | Stapler's web methods, entry points since 2026-12-29, 5; the methods Jelly views call and XStream's converters, 7; winstone, loaded by name, 1 |
| Value not followed | 10 | sizes: the length of an array, mostly IVs, 6; a key kept in a field, 2; an RSA key encoded in the code, 2 |
| API without a spec | 9 | key stores, 4; TLS by opening a URL or with the default `HttpClient`, 3; a certificate path, 1; the CLI's SSH client, 1 |
| Not a use of its own | 5 | bcrypt once per constructor calling another, 4; a generator inside the CLI's bundled Bouncy Castle, 1, not traced |
| Name misread | 2 | `AES/CFB8` reported as CFB |
| Configuration | 1 | a system property with the default SHA-256 in the code, reported as `unknown` |

No name was wrong for lack of following a value, except the property's. What the review doesn't cover: `https` connections whose address is configured, the libraries bundled in the CLI and remoting, Jetty's own TLS, and code marked not reached outside Jenkins' own JARs, but for the session ids'.

### Keycloak's dependencies, a sample reviewed 2026-12-29

100 calls drawn at random, by artifact, from the 255 that choose cryptography in methods of Keycloak's dependencies cryptid marks reached, Bouncy Castle left out; the calls are the bytecode's, not the CBOM's. They're in `src/test/resources/reference/keycloak-26.8.2-dependencies.yaml`, each with the number of calls it stands for, and scored by `KeycloakEndToEndIT`. They were judged before the CBOM was opened, and by the distribution as shipped: what needs a library a user would add doesn't run. Eight entries were corrected after, listed in the file's header: six had a value at another line, or under another name, than the reference's rules say; one class is in two JARs; and one was judged reached with Bouncy Castle's FIPS JARs, which aren't shipped.

| | The sample |
| --- | --- |
| Assets found | 114 of 129, 88.4% |
| Exact names, of those found | 112 of 114 |
| Reported and not expected | 2, a digest beside a key read for Ed25519 |
| Sizes stated, of those the code fixes | 3 of 9 |
| Calls marked reached that Keycloak never runs | 18 of 100, standing for 18% of the 255 |

Counted by calls that Keycloak can run and that should give an asset, 61 of 73 have all of theirs and 12 none, 83.3% when weighted: a table's rows make the count by assets higher.

| Cause | Calls | Which |
| --- | --- | --- |
| Reachability: never run | 18 | a value or flag nobody passes, 11: a provider never set, H2's `-tcpSSL`, `S384` as a digest's name; another JDK or Nashorn inside it, 3; libraries not shipped, 3: Azure's, Bouncy Castle's TLS; vertx-auth's hashes, whose loader nobody calls, 1 |
| API without a spec | 10 | key stores, 8 and one never run; the default TLS factory, 1; a certificate path, 1 |
| Value not followed | 7 | sizes, 6: a key's length checked elsewhere, 3, a key kept in a field, 2, an array's length, 1; the SASL ciphers in a table of objects of another artifact, `unknown` with its cause, 1 |
| Object not followed | 1 | the IV of a cipher kept in a field and initialized in another method |
| Name misread | 2 | `HMACRIPEMD160`, `SHA-512-256` |

What it doesn't show: calls cryptid wrongly marks not reached, as the sample is drawn from the reached ones; those the recording shows. Database drivers count as reached, as each is with its database configured.

## What comes out: errors ranked by cause

Each miss, wrong result and `unknown` gets one cause:

| Cause | What would fix it |
| --- | --- |
| API without a spec | a spec |
| Value not followed | the value analysis |
| Object or relation not followed | findings |
| Too many possibilities | narrowing, or saying that they're only possible |
| Name or parameter misread | the catalog |
| Reachability | entry points or the walk |
| Configuration or runtime data | a source of values besides code, or saying so |

The result is a table of causes by reached uses affected, per application, kept in this document. It decides three things:

1. **The order of the accuracy work** in the roadmap. Each improvement starts by naming the uses it should fix and is checked against them. One that fixes far fewer is reviewed before it's kept.
2. **What the value analysis needs.** Following values and objects is the hardest part of the code to read, 10,450 lines in `bytecode`. Mechanisms that no reached use needs are candidates to remove, measured the same way. The rest is then simplified, with the scores to show that nothing was lost.
3. **Whether to go on this way.** If most errors are configuration, more analysis of bytecode won't help, and reading configuration comes first.

### The ranking, 2026-12-29

By places affected. Keycloak's own code is its reference without the `keycloak-admin-cli` copies and the FIPS module, and with Liquibase's one entry; most of its places aren't known to be reached. The dependencies are the sample's 100 calls, standing for 255. WildFly has no reference, so nothing here is about it.

| Cause | Jenkins | Keycloak's own | Dependencies, sample | What would fix it |
| --- | ---: | ---: | ---: | --- |
| **API without a spec** | **9** | **20** | **10** | specs; the value analysis isn't touched |
| key stores (reported since 2026-12-29) | 4 | 5 | 8 | |
| certificates and CRLs verified (reported since 2026-12-29) | 1 | 11 | 1 | |
| TLS by a URL or the defaults (A5, A8) | 3 | 1 | 1 | |
| OCSP (A2), XML signatures (A6), SSH (A10) | 1 | 3 | 0 | |
| **Marked reached, never runs** (R6) | 0 | 2 | **18** | by reason: a value nobody passes, 11, needs branches decided by values |
| **Runs, marked not reached** (R2, R5) | **13** | 1 | not shown by it; 2 recorded | entry points: web methods and views; the code generated at build time |
| Size not followed (P4, P23) | 10 | not scored | 6 | array lengths, 7; the rest is keys in fields, an encoded key, a length checked elsewhere |
| Name not followed | 0 | 6 | 1 | several mechanisms, none with more than 2 places |
| Name, parameter or primitive misread | 2 | 2 missed, 16 named otherwise | 2 | the catalog; the 16 aren't split by cause, some are keys for one of several algorithms |
| Not a use of its own | 5 | 0 | 0 | |
| Object not followed (P23) | 0 | 0 | 1 | |
| Configuration | 1 | 1 | 0 | both are reported as `unknown`, with the cause |

Keycloak's names not followed: `Ed448` at `AsymmetricSignatureSignerContext:51` and `AsymmetricSignatureVerifierContext:60`, kept in a field; the two names a `switch` leaves at `BCCertificateUtilsProvider:212`; `EC` at `DerUtils:75`; and two where nothing is reported, not even `unknown`, not traced: `AKPUtils:32` and `BaseSAML2BindingBuilder:320`.

What it says to the three questions:

1. **The order.** Specs first: the most missed uses, for the least change. Then what runs and is marked not reached, as each such use is lost to a reader who filters by the mark. Then what never runs: common, but a use too many misleads less than one too few, and its largest part is the hardest.
2. **The value analysis.** Of 39 + 7 places missed for an API or a name, 7 are for a name, so it finds nearly all it's asked for. That doesn't say which of its mechanisms are needed. It can be measured now: each is switched off in turn, and one whose loss moves no score and no reached use on WildFly is a candidate to remove. P16 and the like would each fix a place or none here.
3. **Going on this way.** Yes: configuration is 2 places, and both say so. On WildFly it's expected to be more, not measured.

Tracing the misses corrected two entries of Keycloak's reference, from its source: the thumbprint's `SHA-256` is chosen at `JWKSUtils:152`, not `:175`, and the client secret's HMAC key by the three `HS*ClientSignatureVerifierProviderFactory:32`. It has 350 expected assets now, 298 found, 85.1%; the CBOM is the same.

### Which mechanisms are needed, measured 2026-12-29

Each mechanism of the value analysis, and of following objects between methods, was switched off by itself in a scratch copy, over Jenkins, Keycloak and WildFly. *Reached lost* and *added* are reached uses, by asset and place, over the three; *found lost* is expected assets of the references, of the 527 found. A switch acts on the reading of the providers' registrations too.

| Off | Reached lost | Added | Found lost | What is worse |
| --- | --- | --- | --- | --- |
| Values passed in by callers, all of it (the control) | 616 | 178 | 157 | |
| Parameters kept in fields | 537 | 68 | 49 | |
| Table lookups, by contract | 206 | 16 | 18 | xmlsec's algorithms, all on Keycloak |
| What methods in other JARs return | 159 | 12 | 13 | |
| A constant a parameter selects, reported at the caller | 151 | 46 | 59 | |
| Objects followed into the methods called | 39 | 5 | 0 | 5 of the 9 sizes stated on Jenkins |
| Elements of arrays | 30 | 5 | 0 | |
| Methods overridden in the same JAR, each followed | 26 | 6 | 6 | |
| Conditions in registrations | 24 | 22 | 2 | 23 more wrong names in Keycloak's own code |
| Objects followed to callers | 21 | 1 | 11 | 15 of the 21 in other JARs, and all 11 |
| Calls resolved by the class created | 16 | 10 | 0 | WildFly only |
| Fields read per object | 5 | 2,598 | 3 | wrong ones: 2,306 on WildFly |
| Helpers evaluated on a caller's constants | 0 | 69 | 0 | 16 more wrong names in Keycloak's own code |
| An object followed along its value's route | 0 | 59 | 0 | IVs and sizes of other callers' ciphers |
| A table's rows, for a key passed in | 0 | 8 | 0 | `unknown` again, and 26 links |

Ten change no reached use and no score, by themselves or together. Checking on three applications keeps the implementation practical, and isn't meant to narrow it to them, so each was reviewed for other programs, nine of them on short examples of common code scanned with and without it, now `CommonCodeTest`. **All ten stay:**

| Mechanism | On the three applications | Without it, in common code |
| --- | --- | --- |
| Methods returning their receiver | nothing | `new Spec("SHA3-256").salted().alg()` is `unknown`; two builders' names are mixed, a label reported as an algorithm |
| The order of calls on an object | nothing | a generator initialized for 128 bits, then for 256: each cipher is said to use both |
| Strings concatenated | nothing | `"SHA256with" + conf.alg()` is `unknown` |
| `toUpperCase`, `trim` and the like, which no test had | nothing | `" MD5 ".trim()` is `unknown` |
| Method references | 1 use lost on Keycloak, 1 on WildFly | `MessageDigest::getInstance` isn't reported at all |
| Names of class literals | 22 lost on Keycloak, 30 on WildFly | not tried: providers register their classes so, `put("MessageDigest.X", X.class.getName())` |
| A field read on the method's receiver, from the objects it's called on | 7 lost, 3 added | another object's string is reported as an algorithm |
| Arrays that other code may write | about 66 places on each no longer say that the value may be another | an element a helper overwrites is said to be certain |
| Static fields of other JARs | 4 reasons on WildFly | `Names.HASH` is `unknown` in another JAR only |
| Objects other JARs return | 4 reasons on WildFly | `Names.strong().alg()` is `unknown` in another JAR only |

So the analysis isn't made smaller by leaving something out. What makes it hard to change is how the mechanisms are spread over the classes. Times weren't compared, as two ran at once.

The same examples show what common code needs and the three applications hardly do: a name put together from what a caller passes ([P27](roadmap.md#accuracy)).

## Steps

Each is reviewed before the next.

1. Record Keycloak and match the recording with its CBOM. Done 2026-12-28, see [above](#keycloak-recorded-2026-12-28).
2. Review Jenkins' reached sites, and score them. Done 2026-12-29, see [above](#jenkins-reviewed-2026-12-29); the user's check of a random part is open.
3. Review the sample of Keycloak's dependencies, and score it. Done 2026-12-29, see [above](#keycloaks-dependencies-a-sample-reviewed-2026-12-29); the user's check of a random part is open.
4. Rank the causes, and propose the order of work from it. Proposed 2026-12-29, see [above](#the-ranking-2026-12-29).

Step 1 alone may show that the matching rule or the scenarios need changing, so 2 and 3 are planned in detail after it.

## Open

- Whether the recordings are kept in the repository, or only what they matched, as now.
