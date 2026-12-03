# WildFly benchmark

WildFly EE 42.0.1.Final, measured on 2026-12-03 at `4d93d68`, the third benchmark beside Keycloak 26.8.2 and Jenkins 2.580.3. It's a different kind of program: an application server with no application deployed. It still runs. Its own code is a few hundred artifacts loaded by JBoss Modules, and Elytron is its security layer: SASL and HTTP authentication mechanisms, password storage, credential stores, keystores and TLS. `WildFlyEndToEndIT` checks the stable facts below.

## The SBOM

`src/test/resources/wildfly-ee-42.0.1.Final.cdx.json`, CycloneDX 1.7, comes from provisioning the server with `src/test/wildfly-provisioning/pom.xml`:

```shell
mvn -f src/test/wildfly-provisioning/pom.xml    # -> src/test/wildfly-provisioning/target/server, sbom.cdx.json in it
```

The provisioning uses WildFly's channel, `org.wildfly.channels:wildfly-ee:42.0.1.Final`, so every artifact is the release's. A second channel, `galleon-plugins-override-manifest.yaml`, replaces `wildfly-galleon-plugins` and `wildfly-config-gen` with a local build, 8.2.6.Final-SNAPSHOT from the `sbom-module-dependency-graph` branch, installed with `mvn install`. That build records the JBoss Modules dependency graph: each module's artifacts depend on the artifacts of the modules it depends on, and the root depends on the artifacts nothing else reaches. Channel resolution takes the highest version across channels, and the snapshot outranks the 8.2.3.Final that WildFly's channel pins. The feature pack doesn't need rebuilding. The SBOM's only snapshot is the tool in its metadata.

| | |
| --- | --- |
| root | `pkg:generic/wildfly-ee@42.0.1.final`, no group |
| top-level components | 666, 663 of them `pkg:maven`, the 3 others the generic client JARs `jboss-cli-client`, `jboss-client` and `wildfly-elytron-tool` |
| nested components | 159 Maven ones: 122 in the three client JARs, 37 in Maven JARs bundling them (`narayana-jts-idlj` 11, `jbossxts` 8, `angus-mail` 5, `jansi` 4, …); and `hal-console`'s 161 npm packages |
| dependency entries | 830, none pointing at a missing ref; 175 are `hal-console`'s npm packages |

Once a galleon-plugins release records the graph, the override channel can go.

## The run

```shell
java '-Dquarkus.maven-resolver.repositories.jboss-public-repository-group.url=https://repository.jboss.org/nexus/content/groups/public/' \
    '-Dquarkus.maven-resolver.repositories.shibboleth.url=https://build.shibboleth.net/maven/releases/' \
    -jar target/cryptid.jar src/test/resources/wildfly-ee-42.0.1.Final.cdx.json \
    --application 'org.wildfly*:*' --application 'org.jboss.modules:*' \
    --entry-points src/test/resources/wildfly-entry-points.yaml -o cbom.json
```

- **Repositories**: the OpenSAML and Shibboleth artifacts are on Shibboleth's repository, and `org.glassfish.web:jakarta.servlet.jsp.jstl:3.0.1-jbossorg-1` is on JBoss' public one. Without these two, 16 artifacts don't resolve.
- **Application**: the root has no group, so without `--application` no artifact is the application's and reachability isn't computed.
- **Entry points**: cryptid detects one, jboss-modules' `Main`, from its manifest. jboss-modules loads the server's module and calls its main class by reflection, and the call graph doesn't follow that. `wildfly-entry-points.yaml` supplies what the module `org.jboss.as.standalone` names, `org.jboss.as.server.Main#main`.

692 of 702 artifacts resolve. The 10 that don't are nested Narayana components (XTS and JTS modules). They aren't published on their own, and their classes are analyzed inside `jbossxts` and `narayana-jts-idlj`, which bundle them. A first run takes 16–20 s on 16 cores: 118,682 classes, a call graph of 973,000 methods.

## What cryptid reports

| Entry points | Assets | Algorithms | Material | Protocols | Occurrences | bcprov's | Reached |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| none (no `--application`) | 875 | 619 | 253 | 3 | 4,453 | 2,417 | unknown |
| detected: jboss-modules' `Main` | 629 | 496 | 130 | 3 | 4,051 | 2,017 | 54,039 methods; 71 occurrences, 26 assets |
| supplied: the server's `main` | 635 | 499 | 133 | 3 | 4,081 | 2,045 | 205,904 methods; 271 occurrences, 94 assets |

The entry points change the content, not only the reached flags. With entry points, an occurrence in a provider's class is kept only if it serves a reached use, so Bouncy Castle's provider drops about 370 occurrences and their key material (see [provider resolution](provider-resolution.md)).

141 to 142 components have assets. Most occurrences are Bouncy Castle's (`bcprov`, `bcpkix`, `bcpg`), followed by cryptacular, nimbus-jose-jwt, commons-codec, jgit, jasypt, xmlsec, Netty, JGroups and Apache MINA SSHD. The protocols are TLS, TLSv1.2 and TLSv1.3.

Elytron 2.9.4.Final and the subsystem (WildFly Core 34.0.1.Final), with the server's `main` as entry point:

| Artifact | Reported | Reached |
| --- | --- | ---: |
| `wildfly-elytron-sasl-digest` | DIGEST-MD5's MD5, HMAC-MD5, DES and 3DES, and its digests | 15 of 15 |
| `wildfly-elytron-http-digest` | HTTP DIGEST's MD5 and SHA-256 | 2 of 2 |
| `wildfly-elytron-integration` | the default SSL context's TLS; SHA-1 and SHA-256 certificate fingerprints, chosen by `KeyStoreService`'s callers; RSA-PKCS1-1.5-SHA-256 | 7 of 7 |
| `wildfly-elytron-util` | PBE ciphers (PBES1 with AES-128/HMAC-SHA-1 and DES/MD5), digests, HMAC-SHA-1 | 57 of 57 |
| `wildfly-elytron-sasl-entity`, `-x500-cert`, `-realm-token`, `-encryption`, `-sasl-otp`, `-http-sso`, `-auth-server` | signatures, RSA and DSA keys, AES-CBC, digests | all |
| `wildfly-elytron-http-oidc` | HMAC-SHA-256/384/512, digests, TLS | 4 of 24 |
| `wildfly-elytron-password-impl` | the digests and HMACs under the password types | 0 of 49 |
| `wildfly-elytron-credential-store` | AES-CBC for external storage | 0 of 16 |
| `wildfly-elytron-mechanism-scram` | SHA-1/256/384/512 and their HMACs, chosen in `ScramMechanism` | 0 of 16 |
| `wildfly-elytron-jose-jwk`, `wildfly-elytron-tool` | RSA, EC, SHA-1/256 | 0 |

Undertow has 5 occurrences, 1 of them reached, and WildFly's own subsystems one or two each.

One finding isn't cryptography. `KeyStoreCredentialStore` stores secrets in a keystore as secret keys whose algorithm is `1.2.840.113549.1.7.1`, PKCS#7's `data` OID, and that name is reported as an algorithm, with `secret-key@1.2.840.113549.1.7.1`, at 6 call sites.

## What cryptid misses

`src/test/scripts/CryptoApiRefs.java`, a JBang script on the JDK's Class-File API (JDK 25, which JBang fetches if needed), reads the constant pool of every class in the SBOM's JARs for references to JCA and JSSE factories, and counts the classes with no occurrence in the CBOM. A class without an occurrence isn't always a miss: the algorithm may be chosen, and reported, in a class that passes it in, as SCRAM's are in `ScramMechanism` and not in `ScramServer`. The counts are an upper bound. The cases named below were checked in the bytecode.

```shell
jbang src/test/scripts/CryptoApiRefs.java src/test/resources/wildfly-ee-42.0.1.Final.cdx.json cbom.json [m2-repo] [missed.tsv]
```

### 1. APIs without specs

| API | Classes |
| --- | ---: |
| `SecureRandom` constructors and `getInstance` | 143 |
| `KeyStore#getInstance`, `getDefaultType` | 63 |
| `CertificateFactory#getInstance` | 59 |
| `TrustManagerFactory`, `KeyManagerFactory#getInstance` | 56 |
| `AlgorithmParameters#getInstance` | 23 |
| `SSLContext#getDefault` | 18 |
| `GSSManager#getInstance` (Kerberos) | 18 |
| `Sasl#createSaslClient`, `createSaslServer` | 5 |

Keystore types (JKS, PKCS12), random number generators, Kerberos and SASL mechanism names never appear. For WildFly these matter more than for Keycloak or Jenkins, as Elytron's configuration is mostly made of them.

### 2. Values not followed

For the APIs that have specs, classes calling them with no occurrence:

| API | No occurrence | Classes |
| --- | ---: | ---: |
| `Signature#getInstance` | 31 | 46 |
| `Mac#getInstance` | 22 | 39 |
| `Cipher#getInstance` | 19 | 52 |
| `KeyFactory#getInstance` | 15 | 46 |
| `MessageDigest#getInstance` | 30 | 153 |
| `SecretKeySpec` constructors | 65 | 180 |
| others (`KeyGenerator`, `KeyPairGenerator`, `SecretKeyFactory`, `KeyAgreement`, `SSLContext`, `PBEKeySpec`) | 32 | 133 |

That's 159 classes in 48 artifacts. Checked:

- Undertow's `Hybi07Handshake` passes `getHashAlgorithm()` to `MessageDigest.getInstance`: a virtual call on `this`, which subclasses override with constants.
- `VaultCredentialStore` calls `Cipher.getInstance(adminKey.getAlgorithm())`, a key's algorithm from a field.
- `MaskedPasswordImpl` maps a masked password's algorithm (`masked-MD5-DES`, …) to a PBE name with `MaskedPassword.getPBEName`, a lookup by a value from the password.
- `X509CertificateBuilder` takes the signature algorithm and the key's `getAlgorithm()` from what its caller set.

### 3. Elytron's own algorithms

Elytron implements its password types itself and offers them as `PasswordFactory` services of its own provider: bcrypt, BSD and Unix DES crypt, Unix MD5 and SHA crypt (`crypt-sha-256`, `crypt-sha-512`), Sun MD5 crypt, simple and salted digests, HTTP digest, SCRAM digests, OTP, and masked passwords. `BCryptPasswordImpl` and `UnixDESCryptPasswordImpl` implement Blowfish and DES in plain Java, with no JCA call. The CBOM shows only the digests the others call. Neither Elytron's `PasswordFactory` nor its SPIs have specs or are implementation types, so Elytron provides no assets. This is the same gap Jenkins had with Spring Security's bcrypt.

### 4. Classes the walk doesn't instantiate

Elytron's providers register their services with class names as strings. `WildFlyElytronBaseProvider` registers every `PasswordFactory` algorithm to `org.wildfly.security.password.impl.PasswordFactorySpiImpl`, and the JCA instantiates the class by reflection when it's asked for. Provider resolution reads these registrations for names, but the reachability walk doesn't count the classes as instantiated. So `password-impl`, `credential-store`, `mechanism-scram` and `jose-jwk` are not reached, although the server uses them.

### 5. Configuration

WildFly picks most of its cryptography in `standalone.xml`. The provisioned server's default configuration has:

- Elytron's and WildFly OpenSSL's providers, combined, as the subsystem's final providers;
- HTTP DIGEST for the management interface and HTTP BASIC for applications, and SASL JBOSS-LOCAL-USER and DIGEST-MD5 for both, over properties realms with digested passwords;
- `applicationKS`, a JKS keystore with a self-signed certificate generated for `localhost`, as the key manager of `applicationSSC`, the SSL context of Undertow's HTTPS listener.

The bytecode has the code of every option, and cryptid reports what it finds there. Which options the configuration selects isn't in the bytecode, and the CBOM doesn't say. WildFly OpenSSL's TLS is native code, which bytecode analysis doesn't see at all.

### 6. Nested components resolved on their own

A nested component is bundled in the component it's nested in, so it's analyzed as part of that JAR. It needn't be resolved, and it needn't be in the dependency graph. cryptid does both:

- `SbomReader` collects nested Maven components as artifacts to resolve. Of the 37 nested in Maven JARs, 36 appear nowhere else (the other is `antlr4-runtime`). 26 of them resolve and are analyzed a second time, as standalone JARs, besides inside the JARs bundling them (`angus-core`, `gson`, `jctools-core`, Narayana's `arjuna`, `jta` and `jts`, …). The 10 that don't resolve are only logged.
- An artifact whose components aren't all in the graph has unknown dependencies (`GenerateCbomCommand.inputs`). 165 of 703 Maven coordinates have unknown dependencies, 116 of them only because a nested copy, in the client JARs, has no entry while the top-level one has. That costs little today: the graph only chooses which copy of a class an artifact sees where copies differ (54 classes here).

The three client JARs are `pkg:generic` and aren't resolved. Their nested components are the only way their content is analyzed today. 118 of their 122 are also top-level; the other 4 are `netty-transport-native-unix-common`, `jcl-over-slf4j`, `wildfly-elytron-tool-wrapper` and `wildfly-client-properties`.

## What `WildFlyEndToEndIT` checks

- 692 of 702 artifacts resolved and analyzed.
- The root's purl.
- Lower bounds: 450 assets, 3,300 occurrences, 120 components.
- Reached from the server's `main`:
  - SASL DIGEST-MD5's MD5 at `AbstractDigestMechanism`;
  - HTTP DIGEST's MD5 at `DigestAuthenticationMechanism`;
  - TLS at `DefaultSSLContextService`;
  - SHA-256 at `KeyStoreService`, a value its callers choose.
- Found, not yet reached:
  - SCRAM's HMAC-SHA-256 at `ScramMechanism`;
  - the credential store's AES-CBC.

When cryptid fixes a gap above, the test should check the new finding the way Jenkins' checks bcrypt.
