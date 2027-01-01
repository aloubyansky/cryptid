package io.github.aloubyansky.cryptid.cyclonedx;

import java.lang.constant.ClassDesc;
import java.lang.constant.MethodTypeDesc;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import org.cyclonedx.model.Component;
import org.cyclonedx.model.Dependency;
import org.cyclonedx.model.Evidence;
import org.cyclonedx.model.Property;
import org.cyclonedx.model.component.crypto.AlgorithmProperties;
import org.cyclonedx.model.component.crypto.CryptoProperties;
import org.cyclonedx.model.component.crypto.ProtocolProperties;
import org.cyclonedx.model.component.crypto.RelatedCryptoMaterialProperties;
import org.cyclonedx.model.component.crypto.RelatedCryptographicAsset;
import org.cyclonedx.model.component.crypto.enums.AssetType;
import org.cyclonedx.model.component.crypto.enums.CryptoFunction;
import org.cyclonedx.model.component.crypto.enums.Mode;
import org.cyclonedx.model.component.crypto.enums.Padding;
import org.cyclonedx.model.component.crypto.enums.Primitive;
import org.cyclonedx.model.component.crypto.enums.ProtocolType;
import org.cyclonedx.model.component.crypto.enums.RelatedCryptoMaterialType;
import org.cyclonedx.model.component.evidence.Callstack;
import org.cyclonedx.model.component.evidence.Frame;
import org.cyclonedx.model.component.evidence.Occurrence;

import io.github.aloubyansky.cryptid.AssetOccurrence;
import io.github.aloubyansky.cryptid.CipherSuite;
import io.github.aloubyansky.cryptid.CodeLocation;
import io.github.aloubyansky.cryptid.CryptoAsset;
import io.github.aloubyansky.cryptid.CryptoAssetProperties;
import io.github.aloubyansky.cryptid.EntryPoint;
import io.github.aloubyansky.cryptid.MethodId;
import io.github.aloubyansky.cryptid.spec.CryptographyDefs;

/**
 * Writes crypto assets as CycloneDX components and the dependencies between them.
 *
 * <p>
 * An occurrence's {@code location} and {@code line} are the call's source file and line, its
 * {@code symbol} the method containing the call, and its {@code additionalContext} the called
 * method, both as {@code class#name(descriptor)}.
 *
 * <p>
 * A component's bom-ref is derived from its asset's content, so it is the same in every run
 * and unique among assets of distinct content. Related material for an algorithm is named by its
 * type and the algorithm, e.g. {@code secret-key@AES-256}, {@code public-key@RSA-2048}; without a
 * type, by sonar-cryptography's name and the algorithm, e.g. {@code key@RSA-2048}. Other material
 * is named with the bom-ref appended, e.g. {@code salt@<bom-ref>}, as sonar-cryptography's output
 * names it. CycloneDX's key example names a key exactly like its algorithm; we don't, so that a
 * key and its algorithm, or a public and a private key, aren't one name: see the README's "Names
 * of key material".
 */
final class CryptoAssetComponents {

    /**
     * Assets written as components.
     *
     * @param components one component per asset, in the order of the assets
     * @param dependencies the assets' dependencies on other assets, one entry per asset that has any
     * @param refs the bom-ref of each asset's component
     */
    record Written(List<Component> components, List<Dependency> dependencies, Map<CryptoAsset, String> refs) {
    }

    private CryptoAssetComponents() {
    }

    /**
     * Writes assets as components.
     *
     * @param assets the assets, of distinct content; assets they depend on or that their cipher
     *        suites name must be among them
     * @return the components, their dependencies and their bom-refs
     */
    static Written write(List<CryptoAsset> assets) {
        final Map<CryptoAsset, String> refs = new IdentityHashMap<>();
        for (CryptoAsset a : assets) {
            refs.put(a, bomRef(a));
        }
        final List<Component> components = new ArrayList<>(assets.size());
        final List<Dependency> dependencies = new ArrayList<>();
        for (CryptoAsset a : assets) {
            components.add(component(a, refs));
            // key material links what it's for in relatedCryptographicAssets, as CycloneDX's CBOM guide
            // models it, not as dependencies; algorithms using others have no such field
            if (!a.dependsOn().isEmpty() && !(a.properties() instanceof CryptoAssetProperties.RelatedMaterial)) {
                final Dependency d = new Dependency(refs.get(a));
                for (CryptoAsset target : a.dependsOn()) {
                    d.addDependency(new Dependency(ref(target, refs)));
                }
                dependencies.add(d);
            }
        }
        return new Written(components, dependencies, refs);
    }

    /**
     * Returns the occurrence location of a code location: its source file, prefixed with the
     * artifact's path.
     *
     * @param location the code location
     * @return e.g. {@code org.bouncycastle/bcprov-jdk18on/1.78.1/org/bouncycastle/crypto/engines/AESEngine.java}
     */
    static String location(CodeLocation location) {
        return location.artifact() == null ? location.sourceFile()
                : location.artifact().path() + "/" + location.sourceFile();
    }

    /** A bom-ref derived from the asset's content. */
    private static String bomRef(CryptoAsset asset) {
        return UUID.nameUUIDFromBytes(asset.toString().getBytes(StandardCharsets.UTF_8)).toString();
    }

    private static String ref(CryptoAsset asset, Map<CryptoAsset, String> refs) {
        final String ref = refs.get(asset);
        if (ref == null) {
            throw new IllegalArgumentException("Not among the assets written: " + asset);
        }
        return ref;
    }

    /**
     * 1.7's links from key material to the assets it's for, typed as CycloneDX's examples are:
     * {@code algorithm}, or the material's type, e.g. {@code publicKey}. The algorithm it's for
     * comes first, then the assets it depends on. Key material has no {@code dependsOn}: these are
     * its links.
     */
    private static List<RelatedCryptographicAsset> related(CryptoAsset algorithm, List<CryptoAsset> dependsOn,
            Map<CryptoAsset, String> refs) {
        final List<RelatedCryptographicAsset> result = new ArrayList<>(dependsOn.size() + 1);
        if (algorithm != null) {
            result.add(related(algorithm, refs));
        }
        for (CryptoAsset target : dependsOn) {
            result.add(related(target, refs));
        }
        return result;
    }

    private static RelatedCryptographicAsset related(CryptoAsset target, Map<CryptoAsset, String> refs) {
        final RelatedCryptographicAsset r = new RelatedCryptographicAsset();
        r.setType(relatedType(target.properties()));
        r.setRef(ref(target, refs));
        return r;
    }

    /** The type of a related asset: {@code algorithm}, {@code protocol}, or the material's, in camel case. */
    private static String relatedType(CryptoAssetProperties properties) {
        if (properties instanceof CryptoAssetProperties.RelatedMaterial m && m.type() != null) {
            return MATERIAL_TYPES[m.type().ordinal()];
        }
        return properties instanceof CryptoAssetProperties.Protocol ? "protocol"
                : properties instanceof CryptoAssetProperties.RelatedMaterial ? "relatedCryptoMaterial" : "algorithm";
    }

    /** Each material type in camel case, e.g. {@code privateKey}, by ordinal. */
    private static final String[] MATERIAL_TYPES = camelCase(CryptoAssetProperties.MaterialType.values());

    private static String[] camelCase(CryptoAssetProperties.MaterialType[] types) {
        final String[] result = new String[types.length];
        for (CryptoAssetProperties.MaterialType t : types) {
            final StringBuilder sb = new StringBuilder();
            boolean upper = false;
            for (char c : t.name().toCharArray()) {
                if (c == '_') {
                    upper = true;
                } else {
                    sb.append(upper ? c : Character.toLowerCase(c));
                    upper = false;
                }
            }
            result[t.ordinal()] = sb.toString();
        }
        return result;
    }

    private static Component component(CryptoAsset a, Map<CryptoAsset, String> refs) {
        final Component c = new Component();
        c.setType(Component.Type.CRYPTOGRAPHIC_ASSET);
        final String ref = refs.get(a);
        c.setBomRef(ref);
        c.setName(name(a, ref));
        if (!a.occurrences().isEmpty()) {
            final List<Occurrence> occurrences = new ArrayList<>(a.occurrences().size());
            final List<Property> reached = new ArrayList<>();
            final List<Property> unavailable = new ArrayList<>();
            final List<Property> open = new ArrayList<>();
            final List<Property> unresolved = new ArrayList<>();
            final List<Property> limited = new ArrayList<>();
            AssetOccurrence shortest = null;
            boolean anyKnown = false;
            for (int i = 0; i < a.occurrences().size(); i++) {
                final AssetOccurrence o = a.occurrences().get(i);
                final Occurrence out = new Occurrence();
                final String occurrenceRef = ref + "/occurrence/" + i;
                out.setBomRef(occurrenceRef);
                anyKnown |= o.reachability() != AssetOccurrence.Reachability.UNKNOWN;
                if (o.reachability() == AssetOccurrence.Reachability.REACHED) {
                    reached.add(new Property(REACHED, occurrenceRef + " " + o.reachedBy().size() + " " + firstEntryPoint(o)));
                    // the call stack of the shortest path from an entry point; one only the runtime
                    // reaches, e.g. a service provider's constructor, if there's no other
                    if (shortest == null || better(o, shortest)) {
                        shortest = o;
                    }
                }
                if (!o.unavailable().isEmpty()) {
                    unavailable.add(new Property(UNAVAILABLE, occurrenceRef + " " + String.join(" ", o.unavailable())));
                }
                if (o.openValues()) {
                    open.add(new Property(OPEN_VALUES, occurrenceRef));
                }
                for (String cause : o.unresolved()) {
                    unresolved.add(new Property(UNRESOLVED, occurrenceRef + " " + cause));
                }
                for (String limit : o.limits()) {
                    limited.add(new Property(LIMITED, occurrenceRef + " " + limit));
                }
                out.setLocation(location(o.location()));
                if (o.location().line() > 0) {
                    out.setLine(o.location().line());
                }
                if (o.location().method() != null) {
                    out.setSymbol(o.location().method().toString());
                }
                out.setAdditionalContext(o.location().invokedMethod().toString());
                occurrences.add(out);
            }
            final Evidence evidence = new Evidence();
            evidence.setOccurrences(occurrences);
            if (shortest != null) {
                evidence.setCallstack(callstack(shortest.path()));
            }
            c.setEvidence(evidence);
            c.addProperty(new Property(REACHABILITY, !anyKnown ? "unknown" : reached.isEmpty() ? "not-reached" : "reached"));
            reached.forEach(c::addProperty);
            c.addProperty(
                    new Property(AVAILABILITY, unavailable.size() < a.occurrences().size() ? "available" : "unavailable"));
            unavailable.forEach(c::addProperty);
            open.forEach(c::addProperty);
            unresolved.forEach(c::addProperty);
            limited.forEach(c::addProperty);
        }
        c.setCryptoProperties(properties(a, refs));
        return c;
    }

    /**
     * A component's name: material's type, else its own name, with its algorithm's name, or its own
     * name with its format, else the bom-ref, if it's for no known algorithm; an algorithm's or protocol's own.
     */
    private static String name(CryptoAsset a, String ref) {
        if (a.properties() instanceof CryptoAssetProperties.RelatedMaterial m) {
            if (m.type() == CryptoAssetProperties.MaterialType.INITIALIZATION_VECTOR && m.algorithm() == null) {
                // of a cipher, though which isn't known, as of one whose name isn't
                return RelatedCryptoMaterialType.INITIALIZATION_VECTOR.getName() + "@unknown";
            }
            if (m.algorithm() == null) {
                return a.name() + "@" + (m.format() == null ? ref : m.format());
            }
            return (m.type() == null ? a.name() : RelatedCryptoMaterialType.valueOf(m.type().name()).getName())
                    + "@" + m.algorithm().name();
        }
        return a.name();
    }

    /** The asset property saying whether any of its occurrences is reached: reached, not-reached or unknown. */
    static final String REACHABILITY = "cryptid:reachability";

    /**
     * The asset property of a reached occurrence: its bom-ref, the number of entry points reaching
     * it, and the kind and address, or method, of the one it was first reached from.
     */
    static final String REACHED = "cryptid:reached";

    /** The asset property saying whether the code at any of its occurrences may run: available or unavailable. */
    static final String AVAILABILITY = "cryptid:availability";

    /**
     * The asset property of an occurrence whose code can't run: its bom-ref and the missing
     * classes it can't run without, binary names.
     */
    static final String UNAVAILABLE = "cryptid:unavailable";

    /**
     * The asset property of an occurrence where a value chosen may be other than those the asset
     * was found with, e.g. a runtime value on some path besides the constants: its bom-ref.
     */
    static final String OPEN_VALUES = "cryptid:open-values";

    /**
     * The asset property of an occurrence where a value chosen may be something nothing is known
     * about, one per cause: its bom-ref and the cause, see {@link AssetOccurrence#unresolved()}.
     */
    static final String UNRESOLVED = "cryptid:unresolved";

    /**
     * The asset property of an occurrence a limit of the analysis made less precise, one per limit: its
     * bom-ref and the limit's name, whose value the metadata has, see {@link AssetOccurrence#limits()}.
     */
    static final String LIMITED = "cryptid:limited-by";

    /** The entry point an occurrence was first reached from, as {@code kind address-or-method}, or {@code runtime}. */
    private static String firstEntryPoint(AssetOccurrence o) {
        final MethodId start = o.path().isEmpty() ? null : o.path().get(0);
        EntryPoint first = null;
        for (EntryPoint e : o.reachedBy()) {
            if (e.method().equals(start)) {
                first = e;
                break;
            }
        }
        if (first == null && !o.reachedBy().isEmpty()) {
            first = o.reachedBy().get(0);
        }
        if (first == null) {
            return "runtime";
        }
        return first.kind() + " " + first.address().orElse(first.method().toString());
    }

    /** Whether an occurrence's path makes a better call stack than another's: from an entry point, then shorter. */
    private static boolean better(AssetOccurrence o, AssetOccurrence than) {
        final boolean fromEntry = !o.reachedBy().isEmpty();
        final boolean thanFromEntry = !than.reachedBy().isEmpty();
        if (fromEntry != thanFromEntry) {
            return fromEntry;
        }
        return o.path().size() < than.path().size();
    }

    /** A call stack of a path, innermost first, as a stack trace lists frames. */
    private static Callstack callstack(List<MethodId> path) {
        final List<Frame> frames = new ArrayList<>(path.size());
        for (int i = path.size() - 1; i >= 0; i--) {
            final MethodId m = path.get(i);
            final Frame f = new Frame();
            final int dot = m.className().lastIndexOf('.');
            if (dot > 0) {
                f.setPackageFrame(m.className().substring(0, dot));
            }
            f.setModule(m.className());
            f.setFunction(m.name());
            final List<String> parameters = MethodTypeDesc.ofDescriptor(m.descriptor()).parameterList().stream()
                    .map(ClassDesc::displayName).toList();
            if (!parameters.isEmpty()) {
                f.setParameters(parameters);
            }
            frames.add(f);
        }
        final Callstack callstack = new Callstack();
        callstack.setFrames(frames);
        return callstack;
    }

    private static CryptoProperties properties(CryptoAsset asset, Map<CryptoAsset, String> refs) {
        final CryptoAssetProperties properties = asset.properties();
        final CryptoProperties p = new CryptoProperties();
        p.setOid(properties.oid());
        if (properties instanceof CryptoAssetProperties.Algorithm a) {
            p.setAssetType(AssetType.ALGORITHM);
            final AlgorithmProperties ap = new AlgorithmProperties();
            final Primitive primitive = a.primitive() == null ? null : Primitive.valueOf(a.primitive().name());
            ap.setPrimitive(primitive);
            CryptographyDefs.get().algorithmFamily(asset.name(), primitive == null ? null : primitive.getName())
                    .ifPresent(ap::setAlgorithmFamily);
            ap.setParameterSetIdentifier(a.parameterSet());
            // the registry's identifier where it has the curve; else the name, in the field 1.7 deprecates
            final Optional<String> curve = CryptographyDefs.get().ellipticCurve(a.curve());
            if (curve.isPresent()) {
                ap.setEllipticCurve(curve.get());
            } else {
                ap.setCurve(a.curve());
            }
            ap.setMode(a.mode() == null ? null : Mode.valueOf(a.mode().name()));
            ap.setPadding(a.padding() == null ? null : Padding.valueOf(a.padding().name()));
            if (!a.functions().isEmpty()) {
                ap.setCryptoFunctions(a.functions().stream().map(f -> CryptoFunction.valueOf(f.name())).toList());
            }
            p.setAlgorithmProperties(ap);
        } else if (properties instanceof CryptoAssetProperties.RelatedMaterial m) {
            p.setAssetType(AssetType.RELATED_CRYPTO_MATERIAL);
            final RelatedCryptoMaterialProperties mp = new RelatedCryptoMaterialProperties();
            mp.setType(m.type() == null ? null : RelatedCryptoMaterialType.valueOf(m.type().name()));
            mp.setSize(m.size());
            mp.setFormat(m.format());
            if (m.algorithm() != null || !asset.dependsOn().isEmpty()) {
                mp.setRelatedCryptographicAssets(related(m.algorithm(), asset.dependsOn(), refs));
            }
            p.setRelatedCryptoMaterialProperties(mp);
        } else if (properties instanceof CryptoAssetProperties.Protocol pr) {
            p.setAssetType(AssetType.PROTOCOL);
            final ProtocolProperties pp = new ProtocolProperties();
            pp.setType(pr.type() == null ? null : ProtocolType.valueOf(pr.type().name()));
            pp.setVersion(pr.version());
            if (!pr.cipherSuites().isEmpty()) {
                final List<org.cyclonedx.model.component.crypto.CipherSuite> suites = new ArrayList<>();
                for (CipherSuite s : pr.cipherSuites()) {
                    final org.cyclonedx.model.component.crypto.CipherSuite out = new org.cyclonedx.model.component.crypto.CipherSuite();
                    out.setName(s.name());
                    if (!s.algorithms().isEmpty()) {
                        out.setAlgorithms(s.algorithms().stream().map(x -> ref(x, refs)).toList());
                    }
                    if (!s.identifiers().isEmpty()) {
                        out.setIdentifiers(s.identifiers());
                    }
                    suites.add(out);
                }
                pp.setCipherSuites(suites);
            }
            p.setProtocolProperties(pp);
        }
        return p;
    }
}
