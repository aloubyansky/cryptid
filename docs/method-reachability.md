# Whether given methods are reached: the trial

A trial of [T6](roadmap.md#t6-whether-given-methods-are-reached), 2026-12-30: can the walk tell whether a program reaches the methods a CVE is exploited through? What's open is in the [roadmap](roadmap.md).

A scratch copy asked the walk, once it was done, about methods given by class and name: whether each is reached, by which path, and if not, where the trail ends going back through its callers. The programs are the end-to-end tests': Keycloak 26.8.2 and WildFly EE 42.0.1.

## The CVEs

[OSV](https://osv.dev) was asked about every component of the two SBOMs. It lists 8 advisories for Keycloak's and 1 for WildFly's. Two of Keycloak's are for its own code and give fixes older than 26.8.2 (CVE-2024-9666, CVE-2025-9162), so they are probably fixed. The methods come from the fixes' commits where they're public, otherwise from the advisory's text or the library's code.

*Live*: the version shipped is affected. *Older*: it has the fix, but still has the method, which is enough to ask whether it's reached.

| CVE | Method | Program | Answer | What it shows |
| --- | --- | --- | --- | --- |
| [CVE-2026-118259](https://osv.dev/vulnerability/GHSA-ccrj-gw8r-854m), live | OpenTelemetry's `W3CTraceContextEncoding.decodeTraceState` | Keycloak | reached, through the JDBC driver only | The route of HTTP requests ends at `InstrumentationRecorder.setupVertxTracer`, which nothing reached calls. Probably as tracing is off as shipped, not verified |
| [CVE-2026-119276](https://osv.dev/vulnerability/GHSA-h599-m3w5-9m7x), live | MariaDB's `OkPacket.parse` | Keycloak | reached, from no entry point | It runs only with MariaDB as the database. The driver's CVE-2026-119210 and CVE-2026-119280 are the same |
| [CVE-2026-102554](https://osv.dev/vulnerability/GHSA-xxph-c9ww-hj94), live | Guava's `CompactHashMap.readObject` | Keycloak | no path | Has to be `unknown`: the JDK calls it when deserializing |
| [CVE-2026-3260](https://osv.dev/vulnerability/GHSA-3x3v-w654-m28m), live | Undertow's `MultiPartUploadHandler.parseBlocking` | WildFly | reached | The path is unlikely: from a JMX client to mod_cluster's handler |
| CVE-2026-77310, older | Jackson's `FromStringDeserializer.Std._deserialize` | both | no path; reached since static initializers are followed | [Static initializers](#static-initializers) |
| CVE-2026-33871, older | Netty's `DefaultHttp2FrameReader.readContinuationFrame` | Keycloak | reached | A plain positive |
| CVE-2026-55831, older | Netty's `SpdyFrameDecoder.decode` | both | no path | Nothing creates the codec |
| CVE-2025-58057, older | Netty's `BrotliDecoder.decode` | Keycloak | can't run | brotli4j isn't shipped |
| CVE-2024-32007, older | CXF's `PbesHmacAesWrapKeyDecryptionAlgorithm` | WildFly | not present | |
| CVE-2026-50645, older | CXF's `AttachmentDeserializer.initializeAttachments` | WildFly | no path | It takes a web service deployed |

## Static initializers

Reading or writing a class's static field runs its static initializer (JVMS §5.5). The walk runs one only once a method of the class is reached. `ObjectMapper` reads `BeanDeserializerFactory.instance`, which the initializer creates, so the factory was never instantiated and its methods weren't reached, though their callers were.

With both instructions recorded as calls of the field's owner's `<clinit>`:

| Before, after | Keycloak | WildFly |
| --- | --- | --- |
| Methods reached | 213,175, 263,884 | 204,852, 309,126 |
| Types instantiated | 19,953, 25,790 | 24,056, 36,786 |
| Occurrences reached | 1,229, 1,325 | 575, 1,367 |
| Assets reached | 311, 319 | 118, 299 |
| The walk, one run each | 3.7, 5.3 s | 2.4, 4.2 s |

The assets found are as many as before: 925 and 1,128. Done 2026-12-30, with the same numbers, and 133 occurrences reached on Jenkins instead of 91. The references score as before. The newly reached occurrences were grouped by file and a few of their paths followed, all plausible, but not each was reviewed: 541 of WildFly's are in xmlsec, many from tables an initializer fills, so their code runs without each algorithm being used.

## Findings

- **The entry points don't tell how exposed a method is.** Most methods reached in Keycloak have the same 721 entry points: once something shared, such as start-up, is reached from one, all it leads to counts for each. The path says more, though the shortest one isn't always one that runs.
- **An application server is judged without its deployments.** As shipped, WildFly has no application, so what only deployments use isn't reached.
- **The trail is worth having** once it follows callers of the methods a method overrides, and says which methods create the class. Without that it ended at the method itself for most.
- **An advisory rarely names methods**, and a fix's commit may hold several fixes and unrelated changes, as Netty's do. Methods stay an input.
