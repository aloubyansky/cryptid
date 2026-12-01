# Links per occurrence in a CycloneDX CBOM

A limitation of the CycloneDX model met while generating CBOMs from bytecode, how cryptid works around it, and questions for the CycloneDX CBOM community. Written 2026-12-01 against CycloneDX 1.7.

## The problem

A CBOM generated from code finds a cryptographic asset in many places. CycloneDX records each place as an occurrence of one component (`evidence.occurrences`). Assets are linked to each other at the component level only: an algorithm `dependsOn` the algorithms it uses, and key material lists the algorithms it's for in `relatedCryptographicAssets`.

For a specific asset, such as `AES-128-GCM`, this is enough: every occurrence is the same thing. For a generic one it isn't. A secret key created in one place is for AES, in another for HMAC-SHA-256, in a third for ChaCha20. As one component, the key's links are the union over all its occurrences, and the CBOM says each of those keys may be for any of the algorithms.

Measured on a Keycloak 26.8.2 distribution (548 JARs):

| | |
| --- | --- |
| crypto assets | 523, of which 139 are linked to other assets, by 301 links |
| the generic `secret-key` | 142 occurrences, linked to 53 algorithms |
| occurrences of `secret-key` for exactly one algorithm | 124 of the 142; the most any occurrence is for is 14 |

Other generic assets show the same: `key`, `public-key`, `private-key`.

## What the specification allows

As of 1.7 (the JSON schema, `bom-1.7.schema.json`):

- **Occurrences** have `bom-ref`, `location`, `line`, `offset`, `symbol` and `additionalContext`, unchanged since 1.6. Nothing links from an occurrence.
- **Dependencies** link components and services: `dependency.ref` "references a component or service by its bom-ref attribute", and so do `dependsOn` and `provides`. An occurrence's `bom-ref` can't be the target.
- **`relatedCryptographicAssets`**, new in 1.7 on key material, protocols and certificates, replacing the single `algorithmRef`, is a list of `{type, ref}` on the component: also per component.

So "this key, at `Foo.java:42`, is for AES" has no standard encoding.

## Why it matters

- **Precision.** Readers of the CBOM, and policy checks over it, see a generic key linked to every algorithm it's used with anywhere in the application, instead of the one it's for at each place.
- **Services.** CycloneDX services can `dependsOn` the assets they use. An endpoint reaching one occurrence of `secret-key` would appear to depend, through it, on all 53 algorithms.
- **Reachability.** Tools that tell reached from unreached code (cryptid does, from the application's entry points) know it per occurrence. Through component-level links, a reached key claims the algorithms of its unreached occurrences too.

## Options

1. **Split assets by their links** (what cryptid plans). A component is identified by its name, its properties and its links: a secret key for AES and one for HMAC-SHA-256 are two components, each with the occurrences that are for it. Plain CycloneDX, readable by every tool. Several components then share a name; on Keycloak, 523 components become 656, `secret-key` 39 of them. A tool grouping by name sees 39 `secret-key`s, which `relatedCryptographicAssets` tells apart.
2. **Per-occurrence links in properties**, e.g. `cryptid:` properties naming an occurrence's targets. No more components, but only readers that know the properties get the precision; everyone else reads the union.
3. **A change to the specification**, for instance:
   - `relatedCryptographicAssets` on an occurrence, narrowing the component's for that place;
   - occurrences allowed as the `ref` of a dependency, so that their `bom-ref` can be linked.

## Questions for the community

1. Is splitting a generic asset into several components of the same name, distinguished by their related assets, the intended way to model this, or does it break expectations of tools reading CBOMs?
2. If a component is meant to be one asset, should occurrences be able to carry, or narrow, its links, as in option 3?
3. Should a generic key's name carry what it's for, e.g. `secret-key (AES)`, or should names stay as they are, the relation being in `relatedCryptographicAssets`?
4. Are services meant to `dependsOn` the assets they use, and if so, at the component level only?
