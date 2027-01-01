package io.github.aloubyansky.cryptid.model;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import io.github.aloubyansky.cryptid.CryptoAssetProperties;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.CryptoFunction;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.MaterialType;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.Primitive;
import io.github.aloubyansky.cryptid.CryptoAssetProperties.ProtocolType;
import io.github.aloubyansky.cryptid.OccurrenceMarks;
import io.github.aloubyansky.cryptid.detection.CryptoEvent;
import io.github.aloubyansky.cryptid.detection.CryptoObject;
import io.github.aloubyansky.cryptid.detection.CryptoObject.Link;
import io.github.aloubyansky.cryptid.detection.CryptoObject.LinkKind;
import io.github.aloubyansky.cryptid.detection.DetectionSite;
import io.github.aloubyansky.cryptid.detection.Finding;
import io.github.aloubyansky.cryptid.detection.ObjectId;
import io.github.aloubyansky.cryptid.model.AlgorithmDescription.Match;
import io.github.aloubyansky.cryptid.model.AlgorithmQuery.Parameter;
import io.github.aloubyansky.cryptid.model.AlgorithmQuery.Part;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.ApiSpec;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.Arg;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.Factory;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.ObjectKind;

/**
 * The assets a finding's crypto objects state. An algorithm, a key, material and a protocol state
 * themselves; a factory states the algorithm it's asked for; parameters say more of what they
 * describe. An object with alternatives states an asset for each.
 *
 * <p>
 * An object with several names and a key size states the names without it: which name it's of isn't
 * known (D18), and a pair of the wrong ones, e.g. RSA with EC's 256, is worse than none. So does what a generator made that is
 * initialized with one size after the other.
 *
 * @param assets the assets, each content once, in the order stated
 * @param rejected the names dropped as their API would reject them
 * @param alternatives the most alternatives an object has, as far as counted, if the rest beyond the limit is left
 *        out, but no name; 0 if none is
 * @param unpaired whether key sizes were left out, as which of several algorithms or keys each is of isn't known
 */
public record StatedAssets(List<Asset> assets, List<Rejected> rejected, int alternatives, boolean unpaired) {

    /**
     * Whether alternatives of an object were left out.
     *
     * @return {@code true} if an object has more than the limit
     */
    public boolean limited() {
        return alternatives > 0;
    }

    /**
     * Where an asset occurs.
     *
     * @param at the call, with what its values say beyond their constants
     * @param servedClass the class a registration has to name for the occurrence to count, or {@code
     *        null}, see {@link CryptoEvent.Value#servedClass()}
     */
    public record Place(DetectionSite at, String servedClass) {
    }

    /**
     * A cipher suite a protocol enables.
     *
     * @param name its name
     * @param identifiers its identifiers
     * @param algorithms its algorithms
     */
    public record Suite(String name, List<String> identifiers, List<Asset> algorithms) {
    }

    /**
     * A name dropped, as its API would reject it.
     *
     * @param api the API
     * @param name the name
     * @param at where it was chosen
     */
    public record Rejected(ApiSpec api, String name, Place at) {
    }

    /** An asset stated, equal only to itself: within a finding each content is one asset. */
    public static final class Asset {
        private final AssetContent content;
        private final Asset algorithm;
        private final List<Suite> suites;
        private final Set<Place> places = new LinkedHashSet<>(2);
        private final Set<Asset> dependsOn = new LinkedHashSet<>(0);

        private Asset(Content c) {
            this.content = c.content;
            this.algorithm = c.algorithm;
            this.suites = c.suites;
        }

        /**
         * What it is, but for the assets that are part of it.
         *
         * @return the content, without the algorithm of material and the suites of a protocol
         */
        public AssetContent content() {
            return content;
        }

        /**
         * For material, what it's for.
         *
         * @return the algorithm, or {@code null}
         */
        public Asset algorithm() {
            return algorithm;
        }

        /**
         * For a protocol, its cipher suites.
         *
         * @return the suites, empty if none are known
         */
        public List<Suite> suites() {
            return suites;
        }

        /**
         * Where it occurs.
         *
         * @return the places, each once
         */
        public Collection<Place> places() {
            return Collections.unmodifiableSet(places);
        }

        /**
         * The assets it depends on.
         *
         * @return the assets, each once
         */
        public Collection<Asset> dependsOn() {
            return Collections.unmodifiableSet(dependsOn);
        }

        @Override
        public String toString() {
            return algorithm == null ? content.name() : content.name() + " for " + algorithm;
        }
    }

    /** What identifies an asset within a finding. */
    private record Content(AssetContent content, Asset algorithm, List<Suite> suites) {
    }

    /**
     * The assets a finding states.
     *
     * @param finding the finding
     * @param catalog says what the algorithms are
     * @param mostAlternatives the most algorithms one object states, unless it has more names
     * @return its assets
     */
    public static StatedAssets of(Finding finding, AlgorithmCatalog catalog, int mostAlternatives) {
        return new Stating(finding, catalog, mostAlternatives).state();
    }

    /** An algorithm's name as the code gives it, or {@code null} where the API says which it is. */
    private record Named(ApiSpec api, String name, Place at) {
    }

    /** One of the algorithms an object may be. */
    private record Candidate(AlgorithmQuery query, Place at, List<Candidate> parts) {
    }

    /** What events say of an object besides names, by the factory reading the values, each value once. */
    private static final class Facts {
        final Set<Integer> keySizes = new LinkedHashSet<>(2);
        final Set<Integer> ivSizes = new LinkedHashSet<>(2);
        final Map<Integer, List<Place>> salts = new LinkedHashMap<>(2);
        final Map<Integer, List<Place>> passwords = new LinkedHashMap<>(2);
        final Map<Parameter, Set<Object>> parameters = new EnumMap<>(Parameter.class);
    }

    /** States the assets of one finding. */
    private static final class Stating {

        /** The primitives whose key's size is the algorithm's, e.g. AES-256: not a signature's or a MAC's. */
        private static final Set<Primitive> SIZED_BY_KEY = EnumSet.of(Primitive.BLOCK_CIPHER, Primitive.STREAM_CIPHER,
                Primitive.AE, Primitive.PKE, Primitive.KEY_WRAP);
        private static final Pattern DECIMAL = Pattern.compile("[0-9]+");
        private static final Set<Primitive> ASYMMETRIC = EnumSet.of(Primitive.PKE, Primitive.SIGNATURE,
                Primitive.KEY_AGREE, Primitive.KEM);
        private static final Pattern VERSION = Pattern.compile("(D?TLS|SSL)v(\\d+(?:\\.\\d+)?)", Pattern.CASE_INSENSITIVE);

        private final Finding finding;
        private final AlgorithmCatalog catalog;
        private final Map<Content, Asset> assets = new LinkedHashMap<>();
        private final Set<Rejected> rejected = new LinkedHashSet<>(0);
        private final int mostAlternatives;
        private int alternatives;
        private boolean unpaired;
        /** The algorithms objects state or are for, by object. */
        private final Map<ObjectId, List<Asset>> algorithms = new HashMap<>();
        private final Map<ObjectId, List<Asset>> material = new HashMap<>();
        private final Map<ObjectId, Facts> facts = new HashMap<>();
        /** Links by the objects they're to: what made an object, what uses it, what it describes. */
        private final Map<ObjectId, List<Incoming>> incoming = new HashMap<>();

        private record Incoming(CryptoObject from, Link link) {
        }

        Stating(Finding finding, AlgorithmCatalog catalog, int mostAlternatives) {
            this.finding = finding;
            this.catalog = catalog;
            this.mostAlternatives = mostAlternatives;
            for (CryptoObject o : finding.objects().values()) {
                for (Link l : o.links()) {
                    for (ObjectId to : l.to()) {
                        incoming.computeIfAbsent(to, k -> new ArrayList<>(2)).add(new Incoming(o, l));
                    }
                }
            }
        }

        StatedAssets state() {
            for (CryptoObject o : finding.objects().values()) {
                if (o.kind() == null) {
                    continue;
                }
                switch (o.kind()) {
                    case ALGORITHM -> {
                        // a part is its whole's: an asset of its own only if the whole's description says so
                        if (o.id().equals(finding.root()) || !isPart(o)) {
                            algorithms(o);
                        }
                    }
                    case FACTORY -> algorithms(o);
                    case KEY -> material(o);
                    case MATERIAL -> {
                        if (isKeyStore(o)) {
                            keyStore(o);
                        } else {
                            material(o);
                        }
                    }
                    case PROTOCOL -> protocol(o);
                    case PARAMETERS -> {
                        // of what they describe
                    }
                }
            }
            for (CryptoObject o : finding.objects().values()) {
                final List<Asset> stated = algorithms.get(o.id());
                if (stated != null && (o.kind() == ObjectKind.ALGORITHM || o.kind() == ObjectKind.FACTORY)) {
                    used(o, new HashSet<>(), m -> stated.forEach(a -> dependsOn(a, m)));
                    given(o, stated);
                }
            }
            return new StatedAssets(List.copyOf(assets.values()), List.copyOf(rejected), alternatives, unpaired);
        }

        private boolean isPart(CryptoObject o) {
            for (Incoming i : incoming(o)) {
                if (i.link().kind() == LinkKind.PART) {
                    return true;
                }
            }
            return false;
        }

        private List<Incoming> incoming(CryptoObject o) {
            return incoming.getOrDefault(o.id(), List.of());
        }

        // algorithms

        /** The algorithms an object is, a factory is asked for or a key is for. */
        private List<Asset> algorithms(CryptoObject o) {
            final List<Asset> done = algorithms.get(o.id());
            if (done != null) {
                return done;
            }
            // objects may link each other in cycles
            algorithms.put(o.id(), List.of());
            final List<Asset> result = state(o);
            algorithms.put(o.id(), result);
            return result;
        }

        private List<Asset> state(CryptoObject o) {
            final List<Named> names = names(o);
            if (names.isEmpty()) {
                final Set<Asset> others = new LinkedHashSet<>(2);
                for (Incoming i : incoming(o)) {
                    if (i.link().kind() == LinkKind.MAKES) {
                        others.addAll(algorithms(i.from()));
                    }
                }
                if (others.isEmpty()) {
                    // nothing names it, e.g. Bouncy Castle's KeyParameter: it's for what uses it
                    users(o, new HashSet<>(), others);
                }
                return List.copyOf(others);
            }
            final Set<CryptoFunction> functions = functions(o);
            final List<Named> sets = parameterSets(o, names);
            final Set<Asset> result = new LinkedHashSet<>(2);
            final List<Named> misfits = new ArrayList<>(0);
            final List<Candidate> candidates = candidates(o, fitting(names, misfits), new HashSet<>());
            final boolean several = several(candidates);
            for (Candidate c : candidates) {
                for (Candidate sized : sizedByKey(o, c, several)) {
                    final AlgorithmDescription d = catalog.describe(sized.query());
                    if (d.match() == Match.MISFIT) {
                        misfits.add(new Named(c.query().api(), c.query().name(), c.at()));
                    } else if (!sets.isEmpty() && d.algorithm().properties() instanceof CryptoAssetProperties.Algorithm a
                            && a.parameterSet() == null) {
                        final Set<CryptoFunction> all = EnumSet.noneOf(CryptoFunction.class);
                        all.addAll(functions);
                        all.addAll(a.functions());
                        for (Named n : sets) {
                            final Candidate of = new Candidate(new AlgorithmQuery(n.api(), n.name()), c.at(), List.of());
                            result.add(asset(catalog.describe(of.query()), of, all, generates(o, c)));
                        }
                    } else {
                        result.add(asset(d, sized, functions, generates(o, c)));
                    }
                }
            }
            for (Named n : misfits) {
                rejected.add(new Rejected(n.api(), n.name(), n.at()));
            }
            if (result.isEmpty()) {
                for (Named n : misfits) {
                    final DetectionSite at = n.at().at().withMarks(n.at().at().marks().merge(new OccurrenceMarks(false,
                            List.of("rejected by " + n.api().api() + ": " + n.name()))));
                    final Candidate unknown = new Candidate(new AlgorithmQuery(n.api(), CryptoEvent.UNKNOWN_ALGORITHM),
                            new Place(at, n.at().servedClass()), List.of());
                    result.add(asset(catalog.describe(unknown.query()), unknown, functions, generates(o, unknown)));
                }
            }
            return List.copyOf(result);
        }

        /**
         * The names their API takes, before they're combined with sizes and parts: of a table's rows few
         * may be of its kind, which would be left out if the others counted against the limit.
         */
        private List<Named> fitting(List<Named> names, List<Named> misfits) {
            if (names.size() == 1) {
                return names;
            }
            final List<Named> result = new ArrayList<>(names.size());
            for (Named n : names) {
                final boolean misfit = catalog.describe(new AlgorithmQuery(n.api(), n.name())).match() == Match.MISFIT;
                (misfit ? misfits : result).add(n);
            }
            return result;
        }

        /**
         * The parameter sets of the keys an algorithm works with, where its API says only its family, e.g.
         * Bouncy Castle's MLKEMExtractor: a key of another algorithm it would reject.
         */
        private List<Named> parameterSets(CryptoObject o, List<Named> names) {
            if (o.kind() != ObjectKind.ALGORITHM || names.get(0).name() != null) {
                return List.of();
            }
            final List<Named> sets = new ArrayList<>(0);
            keys(o, new HashSet<>(), key -> {
                for (Named n : names(key)) {
                    if (!CryptoEvent.UNKNOWN_ALGORITHM.equals(n.name())
                            && n.api().args().stream().anyMatch(AlgorithmQuery::isParameterSet)) {
                        sets.add(n);
                    }
                }
            });
            return sets;
        }

        /** The names the calls creating an object give it, or those of what makes it for an algorithm without its own. */
        private List<Named> names(CryptoObject o) {
            ApiSpec creation = null;
            DetectionSite created = null;
            for (CryptoEvent e : o.events()) {
                if (e.spec().creates() == null) {
                    continue;
                }
                final List<Named> names = names(e);
                if (!names.isEmpty()) {
                    // of constructors calling each other, one says it
                    return names;
                }
                if (creation == null) {
                    creation = e.spec();
                    created = e.at();
                }
            }
            if (o.kind() != ObjectKind.ALGORITHM) {
                return List.of();
            }
            for (Incoming i : incoming(o)) {
                // e.g. the signer a builder makes
                if (i.link().kind() == LinkKind.MAKES && i.from().kind() == ObjectKind.FACTORY) {
                    final List<Named> names = names(i.from());
                    if (!names.isEmpty()) {
                        return names;
                    }
                }
            }
            return creation == null ? List.of() : List.of(new Named(creation, null, new Place(created, null)));
        }

        private static List<Named> names(CryptoEvent e) {
            for (Arg arg : e.spec().args()) {
                if (AlgorithmQuery.isName(arg)) {
                    final List<CryptoEvent.Value> values = e.values().get(arg.index());
                    if (values == null && e.spec().action() != null) {
                        // the API says at least the family, e.g. Ascon
                        continue;
                    }
                    if (values == null) {
                        return List.of(new Named(e.spec(), CryptoEvent.UNKNOWN_ALGORITHM, new Place(e.at(), null)));
                    }
                    final List<Named> names = new ArrayList<>(values.size());
                    for (CryptoEvent.Value v : values) {
                        names.add(new Named(e.spec(), v.constant().toString(), new Place(v.location(), v.servedClass())));
                    }
                    return names;
                }
            }
            final Factory action = e.spec().action();
            return e.spec().model() != null || action != null && "ValueActionFactory".equals(action.factory())
                    ? List.of(new Named(e.spec(), null, new Place(e.at(), null)))
                    : List.of();
        }

        /** What an object may be: its names, each with every combination of what else is known. */
        private List<Candidate> candidates(CryptoObject o, List<Named> names, Set<ObjectId> within) {
            if (!within.add(o.id())) {
                return List.of();
            }
            final Facts f = facts(o);
            List<Candidate> result = new ArrayList<>(names.size());
            for (Named n : names) {
                result.add(new Candidate(new AlgorithmQuery(n.api(), n.name()), n.at(), List.of()));
            }
            if (!f.keySizes.isEmpty() && paired(severalNames(names), f.keySizes)) {
                result = combined(result, List.copyOf(f.keySizes), Stating::sized);
            }
            for (Map.Entry<Parameter, Set<Object>> e : f.parameters.entrySet()) {
                result = combined(result, List.copyOf(e.getValue()), (c, value) -> {
                    final Map<Parameter, Object> parameters = new EnumMap<>(Parameter.class);
                    parameters.putAll(c.query().parameters());
                    parameters.put(e.getKey(), value);
                    final AlgorithmQuery q = c.query();
                    return new Candidate(new AlgorithmQuery(q.api(), q.name(), q.keySize(), parameters, q.parts()), c.at(),
                            c.parts());
                });
            }
            // what several calls give as one argument are alternatives: a setParameter replaces another's,
            // e.g. one in each branch
            final Map<Arg, List<Candidate>> given = new LinkedHashMap<>(4);
            final Set<Arg> ofPss = new HashSet<>(2);
            for (Link l : o.links()) {
                if (l.kind() != LinkKind.PART && l.kind() != LinkKind.DESCRIBED_BY) {
                    continue;
                }
                final Arg argument = argument(o, l);
                if (argument == null) {
                    continue;
                }
                final List<Candidate> parts = given.computeIfAbsent(argument, k -> new ArrayList<>(l.to().size()));
                for (ObjectId id : l.to()) {
                    final CryptoObject part = finding.objects().get(id);
                    if (describesPss(part)) {
                        ofPss.add(argument);
                    }
                    parts.addAll(candidates(part, names(part), within));
                }
            }
            for (Map.Entry<Arg, List<Candidate>> e : given.entrySet()) {
                if (!ofPss.contains(e.getKey())) {
                    result = withPart(result, e.getKey(), e.getValue());
                    continue;
                }
                final List<Candidate> described = new ArrayList<>(result.size());
                for (Candidate c : result) {
                    described.addAll(mayBePss(catalog.describe(c.query()).algorithm())
                            ? withPart(List.of(c), e.getKey(), e.getValue())
                            : List.of(c));
                }
                result = described;
            }
            if (o.kind() == ObjectKind.PARAMETERS) {
                for (CryptoEvent e : o.events()) {
                    result = withFurtherNames(result, e);
                }
            }
            within.remove(o.id());
            return result;
        }

        /** Whether an object is parameters of a PSS signature, which any other rejects. */
        private static boolean describesPss(CryptoObject o) {
            for (CryptoEvent e : o.events()) {
                if (e.spec().creates() == ObjectKind.PARAMETERS && e.spec().context() != null
                        && "PSS".equals(e.spec().context().kind())) {
                    return true;
                }
            }
            return false;
        }

        /** Whether an algorithm may take the parameters of a PSS signature, by its name if that's known. */
        private static boolean mayBePss(AssetContent algorithm) {
            // also called after its mask generation function, e.g. SHA256withRSAandMGF1
            final String name = algorithm.name();
            return name.contains("PSS") || name.contains("MGF1") || name.equals("unknown");
        }

        /**
         * Candidates with the algorithms parameters name besides their first, e.g. a PSS signature's mask
         * generation function after its digest, each with what the call says of it, e.g. its own digest.
         */
        private List<Candidate> withFurtherNames(List<Candidate> candidates, CryptoEvent e) {
            List<Candidate> result = candidates;
            boolean first = true;
            for (Arg arg : e.spec().args()) {
                if (!AlgorithmQuery.isName(arg)) {
                    continue;
                }
                if (first) {
                    first = false;
                    continue;
                }
                List<Candidate> named = of(e, arg);
                for (Arg own : e.spec().args()) {
                    if (own.movedUnder() != null && own.movedUnder() == arg.index() && own.value() != null
                            && "AlgorithmFactory".equals(own.value().factory())) {
                        named = withPart(named, own, of(e, own));
                    }
                }
                result = withPart(result, arg, named);
            }
            return result;
        }

        /** The algorithms an argument's values name. */
        private static List<Candidate> of(CryptoEvent e, Arg arg) {
            final List<CryptoEvent.Value> values = e.values().getOrDefault(arg.index(), List.of());
            final List<Candidate> result = new ArrayList<>(values.size());
            for (CryptoEvent.Value v : values) {
                result.add(new Candidate(new AlgorithmQuery(e.spec(), v.constant().toString()),
                        new Place(v.location(), v.servedClass()), List.of()));
            }
            return result;
        }

        /** Candidates, each with every part it may have, or as they are if there is none. */
        private List<Candidate> withPart(List<Candidate> candidates, Arg argument, List<Candidate> parts) {
            return parts.isEmpty() ? candidates : combined(candidates, parts, (c, part) -> {
                final AlgorithmQuery q = c.query();
                return new Candidate(new AlgorithmQuery(q.api(), q.name(), q.keySize(), q.parameters(),
                        with(q.parts(), new Part(argument, part.query()))), c.at(), with(c.parts(), part));
            });
        }

        private static <T> List<T> with(List<T> list, T last) {
            final List<T> result = new ArrayList<>(list.size() + 1);
            result.addAll(list);
            result.add(last);
            return result;
        }

        private interface Combination<T> {
            Candidate of(Candidate c, T option);
        }

        /**
         * Candidates, each with the options it may have: up to the limit, and from there each with its first
         * only, as a candidate left out would be a name lost.
         */
        private <T> List<Candidate> combined(List<Candidate> candidates, List<T> options, Combination<T> combination) {
            final List<Candidate> result = new ArrayList<>(Math.min(candidates.size() * options.size(),
                    candidates.size() + mostAlternatives));
            for (Candidate c : candidates) {
                boolean first = true;
                for (T option : options) {
                    if (!first && result.size() >= mostAlternatives) {
                        alternatives = Math.max(alternatives, candidates.size() * options.size());
                        break;
                    }
                    first = false;
                    result.add(combination.of(c, option));
                }
            }
            return result;
        }

        private static Candidate sized(Candidate c, Integer size) {
            final AlgorithmQuery q = c.query();
            return new Candidate(new AlgorithmQuery(q.api(), q.name(), size, q.parameters(), q.parts()), c.at(), c.parts());
        }

        /** The argument a link's object is given as, as its call's spec has it. */
        private static Arg argument(CryptoObject o, Link l) {
            final CryptoEvent e = event(o, l);
            if (e != null) {
                for (Arg arg : e.spec().args()) {
                    if (arg.index() == l.argument()) {
                        return arg;
                    }
                }
            }
            return null;
        }

        /** The call making a link: of an object's calls at one place, the one linking that argument. */
        private static CryptoEvent event(CryptoObject o, Link l) {
            for (CryptoEvent e : o.events()) {
                if (e.at().equals(l.at())) {
                    for (Arg arg : e.spec().args()) {
                        if (arg.link() && arg.index() == l.argument()) {
                            return e;
                        }
                    }
                }
            }
            return null;
        }

        /** An algorithm without a size of its own, with each its keys have, if that is the algorithm's too. */
        private List<Candidate> sizedByKey(CryptoObject o, Candidate c, boolean several) {
            if (o.kind() != ObjectKind.ALGORITHM || c.query().keySize() != null) {
                return List.of(c);
            }
            final Set<Integer> sizes = new LinkedHashSet<>(2);
            keys(o, new HashSet<>(), key -> {
                final Set<Integer> own = keySizes(key);
                if (own.isEmpty()) {
                    sizes.add(null);
                } else {
                    sizes.addAll(own);
                }
            });
            // null is a key of unknown size
            if (sizes.isEmpty() || sizes.size() == 1 && sizes.contains(null)
                    || !(catalog.describe(c.query()).algorithm().properties() instanceof CryptoAssetProperties.Algorithm a)
                    || !SIZED_BY_KEY.contains(a.primitive()) || !paired(several, sizes)) {
                return List.of(c);
            }
            return combined(List.of(c), new ArrayList<>(sizes), Stating::sized);
        }

        /** Whether an algorithm states a size, which then says which of a key's are for it. */
        private static boolean sized(Asset algorithm) {
            return algorithm.content().properties() instanceof CryptoAssetProperties.Algorithm a && a.parameterSet() != null;
        }

        /**
         * Whether it's known which name a size goes with: only of a single one. Even one size may be meant
         * for one of several names, e.g. the 1024 bytes xmlsec cuts a key to, for the HMACs of its table's rows.
         */
        private boolean paired(boolean severalNames, Set<Integer> sizes) {
            if (!severalNames || sizes.isEmpty()) {
                return true;
            }
            unpaired = true;
            return false;
        }

        private static boolean severalNames(List<Named> names) {
            return names.stream().map(Named::name).distinct().limit(2).count() > 1;
        }

        /** Whether candidates are of several algorithms, by their own names or their parts', e.g. a mode's engines. */
        private boolean several(List<Candidate> candidates) {
            return candidates.size() > 1
                    && candidates.stream().map(c -> catalog.describe(c.query()).algorithm().name()).distinct().limit(2)
                            .count() > 1;
        }

        /** Whether what an object made may be of any of its sizes: not if it's given them one after the other. */
        private boolean madeWith(CryptoObject maker, Set<Integer> sizes) {
            if (sizes.size() < 2 || maker.events().stream().noneMatch(CryptoEvent::again)) {
                return true;
            }
            unpaired = true;
            return false;
        }

        /** Passes on the keys an algorithm works with, given to its calls or in parameters. */
        private void keys(CryptoObject o, Set<ObjectId> seen, Consumer<CryptoObject> to) {
            if (!seen.add(o.id())) {
                return;
            }
            for (Link l : o.links()) {
                if (l.kind() == LinkKind.USES) {
                    final CryptoEvent e = event(o, l);
                    // the key a cipher wraps isn't the one it works with
                    if (e != null && e.spec().action() != null && "CipherActionFactory".equals(e.spec().action().factory())) {
                        continue;
                    }
                    for (ObjectId id : l.to()) {
                        final CryptoObject used = finding.objects().get(id);
                        if (used.kind() == ObjectKind.KEY) {
                            to.accept(used);
                        }
                    }
                } else if (l.kind() == LinkKind.DESCRIBED_BY) {
                    l.to().forEach(id -> keys(finding.objects().get(id), seen, to));
                } else if (l.kind() == LinkKind.MAKES && o.kind() == ObjectKind.ALGORITHM) {
                    // given to the call making something, e.g. the public key a KEM encapsulates a secret for
                    l.to().forEach(id -> keys(finding.objects().get(id), seen, to));
                }
            }
        }

        /** The sizes a key may have: its own, else those given to what made it. */
        private Set<Integer> keySizes(CryptoObject key) {
            final Set<Integer> own = facts(key).keySizes;
            if (!own.isEmpty()) {
                return paired(severalNames(names(key)), own) ? own : Set.of();
            }
            final Set<Integer> made = new LinkedHashSet<>(2);
            for (Incoming i : incoming(key)) {
                if (i.link().kind() == LinkKind.MAKES) {
                    final Set<Integer> sizes = facts(i.from()).keySizes;
                    if (paired(severalNames(names(i.from())), sizes) && madeWith(i.from(), sizes)) {
                        made.addAll(sizes);
                    }
                }
            }
            return made;
        }

        /**
         * Whether an object may generate keys: of keys and factories, only a generator does. A {@code
         * SecretKeySpec} or a {@code KeyFactory} makes a key of what the code has.
         */
        private static boolean generates(CryptoObject o, Candidate c) {
            if (o.kind() != ObjectKind.KEY && o.kind() != ObjectKind.FACTORY) {
                return true;
            }
            final String api = c.query().api().api();
            return api.substring(0, api.indexOf('#')).endsWith("Generator");
        }

        /** An algorithm's asset, with those of its parts that are assets of their own. */
        private Asset asset(AlgorithmDescription d, Candidate c, Set<CryptoFunction> functions, boolean generates) {
            final CryptoAssetProperties.Algorithm a = (CryptoAssetProperties.Algorithm) d.algorithm().properties();
            final Set<CryptoFunction> all = EnumSet.noneOf(CryptoFunction.class);
            all.addAll(a.functions());
            if (!generates) {
                // naming a key's algorithm, e.g. to wrap bytes in a SecretKeySpec, generates none
                all.remove(CryptoFunction.KEYGEN);
            }
            all.addAll(functions);
            final Asset asset = asset(new AssetContent(d.algorithm().name(), new CryptoAssetProperties.Algorithm(a.primitive(),
                    a.parameterSet(), a.curve(), a.mode(), a.padding(), all, a.oid())), null, List.of(), c.at());
            for (AlgorithmDescription own : d.ownAssets()) {
                final Candidate of = part(c, own.algorithm().name());
                final Asset part = asset(own, of == null ? c : of, Set.of(), true);
                if (part != asset) {
                    asset.dependsOn.add(part);
                }
            }
            return asset;
        }

        /** The part of an algorithm, or a part's, that is an algorithm of a name; {@code null} if none is. */
        private Candidate part(Candidate c, String name) {
            for (Candidate part : c.parts()) {
                if (catalog.describe(part.query()).algorithm().name().equals(name)) {
                    return part;
                }
                final Candidate of = part(part, name);
                if (of != null) {
                    return of;
                }
            }
            return null;
        }

        private Asset asset(AssetContent content, Asset algorithm, List<Suite> suites, Place at) {
            final Asset asset = assets.computeIfAbsent(new Content(content, algorithm, suites), Asset::new);
            asset.places.add(at);
            return asset;
        }

        // material

        private List<Asset> material(CryptoObject o) {
            final List<Asset> done = material.get(o.id());
            if (done != null) {
                return done;
            }
            final Set<Asset> result = new LinkedHashSet<>(2);
            final boolean key = o.kind() == ObjectKind.KEY;
            // the vector another caller of the helper gives its cipher isn't for this one's algorithm
            final List<Asset> of = !key && mayBeAnothers(o) ? List.of() : algorithms(o);
            Set<Integer> sizes = key ? keySizes(o) : ivSizes(o);
            if (key && !paired(of.stream().filter(a -> !sized(a)).map(a -> a.content().name()).distinct().limit(2).count() > 1,
                    sizes)) {
                sizes = Set.of();
            }
            final boolean named = key && named(o);
            for (Asset algorithm : of.isEmpty() ? Collections.<Asset> singletonList(null) : of) {
                // where its algorithm is chosen, as any value is reported where what selects it is
                // chosen: the call creating it may be a helper's shared by many, even in another JAR,
                // e.g. Keycloak's KeyUtils.loadSecretKey, which doesn't say who wants the key
                for (Place at : named && !algorithm.places.isEmpty() ? List.copyOf(algorithm.places) : places(o)) {
                    for (MaterialType type : key ? keyTypes(o, algorithm) : List.of(MaterialType.INITIALIZATION_VECTOR)) {
                        boolean stated = false;
                        for (Integer size : sizes) {
                            if (!key || mayHaveSize(algorithm, size)) {
                                result.add(material(type, size, algorithm, at));
                                stated = true;
                            }
                        }
                        if (!stated) {
                            result.add(material(type, null, algorithm, at));
                        }
                    }
                }
            }
            if (key) {
                given(o, of);
            }
            final List<Asset> all = List.copyOf(result);
            material.put(o.id(), all);
            return all;
        }

        /** Whether an object may be given to the object another caller got from the helper creating the finding's. */
        private boolean mayBeAnothers(CryptoObject o) {
            return finding.shared() && o.id().object().method() != finding.root().object().method();
        }

        private static boolean isKeyStore(CryptoObject o) {
            for (CryptoEvent e : o.events()) {
                if (e.spec().creates() != null && "key-store".equals(e.spec().material())) {
                    return true;
                }
            }
            return false;
        }

        /** A key store of each format its creation names, where it's chosen, or of an unknown one. */
        private void keyStore(CryptoObject o) {
            boolean named = false;
            for (CryptoEvent e : o.events()) {
                for (List<CryptoEvent.Value> values : e.values().values()) {
                    for (CryptoEvent.Value v : values) {
                        if ("KeyStoreTypeFactory".equals(v.spec().factory())) {
                            final String format = v.constant().toString();
                            // the JCA ignores the case of a type
                            keyStore(CryptoEvent.UNKNOWN_ALGORITHM.equals(format) ? null : format.toUpperCase(Locale.ROOT),
                                    new Place(v.location(), v.servedClass()));
                            named = true;
                        }
                    }
                }
            }
            if (!named) {
                // e.g. the file's
                places(o).forEach(at -> keyStore(null, at));
            }
        }

        private void keyStore(String format, Place at) {
            asset(new AssetContent("key-store",
                    new CryptoAssetProperties.RelatedMaterial(MaterialType.OTHER, null, format, null, null)), null, List.of(),
                    at);
        }

        private Asset material(MaterialType type, Integer size, Asset algorithm, Place at) {
            final String name = type == MaterialType.INITIALIZATION_VECTOR ? "iv"
                    : type.name().toLowerCase(Locale.ROOT).replace('_', '-');
            final AssetContent content = new AssetContent(name, new CryptoAssetProperties.RelatedMaterial(type, size, null));
            Asset asset = null;
            for (Place p : counted(at, algorithm)) {
                asset = asset(content, algorithm, List.of(), p);
            }
            return asset;
        }

        /**
         * A place of material for an algorithm: it counts where the algorithm does. A provider's class
         * naming an algorithm makes its keys in code it shares with others, e.g. Bouncy Castle's
         * BaseKeyGenerator, which by itself would have keys of algorithms nothing uses.
         */
        private static List<Place> counted(Place at, Asset algorithm) {
            if (at.servedClass() != null || algorithm == null || algorithm.places.isEmpty()) {
                return List.of(at);
            }
            final Set<Place> result = new LinkedHashSet<>(2);
            for (Place p : algorithm.places) {
                if (p.servedClass() == null) {
                    return List.of(at);
                }
                result.add(new Place(at.at(), p.servedClass()));
            }
            return List.copyOf(result);
        }

        /** Whether an algorithm may have a key of a size: it's of another only if its own says so. */
        private static boolean mayHaveSize(Asset algorithm, Integer size) {
            return algorithm == null || size == null
                    || !(algorithm.content.properties() instanceof CryptoAssetProperties.Algorithm a)
                    || !SIZED_BY_KEY.contains(a.primitive()) || a.parameterSet() == null
                    || a.parameterSet().equals(size.toString());
        }

        /** The calls creating an object, or for what comes with another, those creating that one. */
        /** Whether a key's algorithm is named by its own creation or by what makes it, not by what uses it. */
        private boolean named(CryptoObject key) {
            if (!names(key).isEmpty()) {
                return true;
            }
            for (Incoming i : incoming(key)) {
                if (i.link().kind() == LinkKind.MAKES && !names(i.from()).isEmpty()) {
                    return true;
                }
            }
            return false;
        }

        /** Where the calls creating an object are, or those linking one without a call of its own. */
        private List<Place> places(CryptoObject o) {
            for (CryptoEvent e : o.events()) {
                if (e.spec().creates() != null) {
                    return List.of(new Place(e.at(), null));
                }
            }
            final Set<Place> places = new LinkedHashSet<>(2);
            for (Incoming i : incoming(o)) {
                places.add(new Place(i.link().at(), null));
            }
            return List.copyOf(places);
        }

        private Set<Integer> ivSizes(CryptoObject o) {
            if (!o.events().isEmpty()) {
                return facts(o).ivSizes;
            }
            // held by parameters, whose call says it
            final Set<Integer> sizes = new LinkedHashSet<>(2);
            for (Incoming i : incoming(o)) {
                sizes.addAll(facts(i.from()).ivSizes);
            }
            return sizes;
        }

        private static List<MaterialType> keyTypes(CryptoObject o, Asset algorithm) {
            if (o.type() != null) {
                return List.of(MaterialType.valueOf(o.type().toUpperCase(Locale.ROOT).replace('-', '_')));
            }
            for (CryptoEvent e : o.events()) {
                if (e.spec().creates() == ObjectKind.KEY) {
                    // KeyFactory#generatePublic, RSAPublicKeyParameters#<init>
                    final String api = e.spec().api().substring(0, e.spec().api().indexOf('('));
                    final String name = api.endsWith("#<init>")
                            ? api.substring(Math.max(api.lastIndexOf('.'), api.lastIndexOf('$')) + 1)
                            : api.substring(api.indexOf('#') + 1);
                    if (name.contains("Private")) {
                        return List.of(MaterialType.PRIVATE_KEY);
                    }
                    if (name.contains("Public")) {
                        return List.of(MaterialType.PUBLIC_KEY);
                    }
                }
            }
            // one of a pair, but not said which
            return List.of(algorithm != null && algorithm.content.properties() instanceof CryptoAssetProperties.Algorithm a
                    && ASYMMETRIC.contains(a.primitive()) ? MaterialType.KEY : MaterialType.SECRET_KEY);
        }

        /** The algorithms using an object, itself or in parameters. */
        private void users(CryptoObject o, Set<ObjectId> seen, Set<Asset> result) {
            if (!seen.add(o.id())) {
                return;
            }
            for (Incoming i : incoming(o)) {
                if (i.link().kind() == LinkKind.MAKES) {
                    continue;
                }
                if (i.from().kind() == ObjectKind.ALGORITHM || i.from().kind() == ObjectKind.FACTORY) {
                    result.addAll(algorithms(i.from()));
                } else {
                    users(i.from(), seen, result);
                }
            }
        }

        /** Passes on the material an object uses, itself or in parameters. */
        private void used(CryptoObject o, Set<ObjectId> seen, Consumer<Asset> user) {
            if (!seen.add(o.id())) {
                return;
            }
            for (Link l : o.links()) {
                for (ObjectId id : l.to()) {
                    if (l.kind() == LinkKind.USES) {
                        final CryptoObject used = finding.objects().get(id);
                        if (used.kind() == ObjectKind.KEY || !mayBeAnothers(used)) {
                            material.getOrDefault(id, List.of()).forEach(user);
                        }
                    } else if (l.kind() == LinkKind.DESCRIBED_BY) {
                        used(finding.objects().get(id), seen, user);
                    }
                }
            }
        }

        private static void dependsOn(Asset algorithm, Asset m) {
            final CryptoAssetProperties.RelatedMaterial p = (CryptoAssetProperties.RelatedMaterial) m.content.properties();
            // of a cipher with an IV or keys for alternatives, each has its own
            if (p.type() == MaterialType.INITIALIZATION_VECTOR ? m.algorithm == null || m.algorithm == algorithm
                    : mayHaveSize(algorithm, p.size())) {
                algorithm.dependsOn.add(m);
            }
        }

        /** The salts and passwords given with an object, of which only the length is known. */
        private void given(CryptoObject o, List<Asset> of) {
            final Facts f = facts(o);
            boolean ofPss = false;
            for (Link l : o.links()) {
                ofPss |= l.kind() == LinkKind.DESCRIBED_BY
                        && l.to().stream().anyMatch(id -> describesPss(finding.objects().get(id)));
            }
            for (Asset algorithm : of) {
                if (!ofPss || mayBePss(algorithm.content())) {
                    f.salts.forEach((size, places) -> places
                            .forEach(p -> algorithm.dependsOn.add(material(MaterialType.SALT, size, algorithm, p))));
                }
                f.passwords.forEach((size, places) -> places
                        .forEach(p -> algorithm.dependsOn.add(material(MaterialType.PASSWORD, size, algorithm, p))));
            }
        }

        // protocols

        private void protocol(CryptoObject o) {
            final List<CryptoEvent.Value> protocols = new ArrayList<>(2);
            final List<CryptoEvent.Value> names = new ArrayList<>(0);
            protocolValues(o, new HashSet<>(), protocols, names);
            final List<Suite> suites = new ArrayList<>(names.size());
            final Set<String> seen = new HashSet<>();
            for (CryptoEvent.Value v : names) {
                if (seen.add(v.constant().toString())) {
                    final CipherSuiteDescription d = catalog.cipherSuite(v.constant().toString());
                    final Place at = new Place(v.location(), v.servedClass());
                    final List<Asset> of = new ArrayList<>(d.algorithms().size());
                    for (AlgorithmDescription a : d.algorithms()) {
                        of.add(asset(a, new Candidate(null, at, List.of()), Set.of(), true));
                    }
                    suites.add(new Suite(d.name(), d.identifiers(), List.copyOf(of)));
                }
            }
            final List<Suite> all = List.copyOf(suites);
            if (protocols.isEmpty()) {
                asset(new AssetContent("TLS", new CryptoAssetProperties.Protocol(ProtocolType.TLS, null, null, null)), null,
                        all,
                        new Place(o.events().get(0).at(), null));
            }
            for (CryptoEvent.Value v : protocols) {
                asset(protocol(v.constant().toString()), null, all, new Place(v.location(), v.servedClass()));
            }
        }

        /** Collects the names of the protocols and suites set on a protocol's object or on its parameters. */
        private void protocolValues(CryptoObject o, Set<ObjectId> seen, List<CryptoEvent.Value> protocols,
                List<CryptoEvent.Value> suites) {
            if (!seen.add(o.id())) {
                return;
            }
            for (CryptoEvent e : o.events()) {
                for (List<CryptoEvent.Value> values : e.values().values()) {
                    for (CryptoEvent.Value v : values) {
                        switch (v.spec().factory()) {
                            case "ProtocolFactory" -> protocols.add(v);
                            case "CipherSuiteFactory" -> suites.add(v);
                            default -> {
                                // says nothing of a protocol
                            }
                        }
                    }
                }
            }
            for (Link l : o.links()) {
                if (l.kind() == LinkKind.DESCRIBED_BY) {
                    l.to().forEach(id -> protocolValues(finding.objects().get(id), seen, protocols, suites));
                }
            }
        }

        /** A protocol by Java's standard name: of those without a version, e.g. {@code SSL}, each enables TLS. */
        private static AssetContent protocol(String name) {
            final Matcher m = VERSION.matcher(name);
            final String family = m.matches() ? m.group(1).toUpperCase(Locale.ROOT)
                    : name.toUpperCase(Locale.ROOT).startsWith("DTLS") ? "DTLS" : "TLS";
            final String version = !m.matches() ? null : m.group(2).contains(".") ? m.group(2) : m.group(2) + ".0";
            return new AssetContent(family, new CryptoAssetProperties.Protocol(
                    "DTLS".equals(family) ? ProtocolType.DTLS : ProtocolType.TLS, version, null, null));
        }

        // what events say

        private Facts facts(CryptoObject o) {
            Facts f = facts.get(o.id());
            if (f == null) {
                f = new Facts();
                facts.put(o.id(), f);
                facts(o, f, new HashSet<>());
            }
            return f;
        }

        /** Adds what an object's calls say, and its parameters'. */
        private void facts(CryptoObject o, Facts f, Set<ObjectId> seen) {
            if (!seen.add(o.id())) {
                return;
            }
            for (CryptoEvent e : o.events()) {
                for (List<CryptoEvent.Value> values : e.values().values()) {
                    for (CryptoEvent.Value v : values) {
                        fact(v, f);
                    }
                }
            }
            for (Link l : o.links()) {
                if (l.kind() == LinkKind.DESCRIBED_BY) {
                    l.to().forEach(id -> facts(finding.objects().get(id), f, seen));
                }
            }
        }

        private static void fact(CryptoEvent.Value v, Facts f) {
            switch (v.spec().factory()) {
                case "KeySizeFactory" -> size(v, f.keySizes::add);
                case "InitializationVectorSizeFactory" -> size(v, f.ivSizes::add);
                case "SaltSizeFactory" -> size(v, s -> f.salts.computeIfAbsent(s, k -> new ArrayList<>(1))
                        .add(new Place(v.location(), v.servedClass())));
                case "PasswordSizeFactory" -> size(v, s -> f.passwords.computeIfAbsent(s, k -> new ArrayList<>(1))
                        .add(new Place(v.location(), v.servedClass())));
                case "BlockSizeFactory" -> size(v, s -> parameter(f, Parameter.BLOCK_SIZE, s));
                case "DigestSizeFactory" -> size(v, s -> parameter(f, Parameter.DIGEST_SIZE, s));
                case "MacSizeFactory", "TagSizeFactory" -> size(v, s -> parameter(f, Parameter.TAG_SIZE, s));
                case "CurveFactory" -> parameter(f, Parameter.CURVE, v.constant().toString());
                case "ParameterIdentifierFactory" -> parameter(f, Parameter.PARAMETER_SET, v.constant().toString());
                default -> {
                    // a name, what the algorithm is used for, or a protocol's
                }
            }
        }

        private static void parameter(Facts f, Parameter p, Object value) {
            f.parameters.computeIfAbsent(p, k -> new LinkedHashSet<>(2)).add(value);
        }

        /** Passes on a size in bits, if the constant is one. */
        private static void size(CryptoEvent.Value v, Consumer<Integer> to) {
            final String unit = v.spec().config().getOrDefault("interpretAsUnitType", "BIT");
            if ("PRIME_P".equals(unit)) {
                // the prime itself, whose length is the key's
                if (v.constant() instanceof String p && DECIMAL.matcher(p).matches()) {
                    to.accept(new BigInteger(p).bitLength());
                }
            } else if ("BYTE".equals(unit) && v.constant() instanceof String s && !s.isEmpty()) {
                // the bytes themselves, e.g. "secret".getBytes()
                to.accept(s.getBytes(StandardCharsets.UTF_8).length * 8);
            } else if (v.constant() instanceof Integer n && n > 0) {
                to.accept("BYTE".equals(unit) ? n * 8 : n);
            }
        }

        /** What the calls on an object use it for, and for a factory of algorithms those on what it makes. */
        private Set<CryptoFunction> functions(CryptoObject o) {
            final Set<CryptoFunction> result = EnumSet.noneOf(CryptoFunction.class);
            functions(o, result);
            if (o.kind() == ObjectKind.FACTORY) {
                for (Link l : o.links()) {
                    for (ObjectId id : l.to()) {
                        final CryptoObject made = finding.objects().get(id);
                        if (l.kind() == LinkKind.MAKES && made.kind() == ObjectKind.ALGORITHM) {
                            functions(made, result);
                        }
                    }
                }
            }
            return result;
        }

        private static void functions(CryptoObject o, Set<CryptoFunction> result) {
            for (CryptoEvent e : o.events()) {
                final Factory action = e.spec().action();
                if (action != null) {
                    switch (action.config().getOrDefault("action", "")) {
                        case "SIGN" -> result.add(CryptoFunction.SIGN);
                        case "VERIFY" -> result.add(CryptoFunction.VERIFY);
                        case "WRAP" -> result.add(CryptoFunction.ENCAPSULATE);
                        default -> {
                            // makes a key, or names the algorithm
                        }
                    }
                }
                if (e.spec().creates() != null) {
                    continue;
                }
                for (List<CryptoEvent.Value> values : e.values().values()) {
                    for (CryptoEvent.Value v : values) {
                        switch (v.spec().factory()) {
                            case "OperationModeFactory" -> mode(v.constant(), result);
                            case "BooleanFactory" -> forward(e.spec(), v.constant(), result);
                            default -> {
                                // no use
                            }
                        }
                    }
                }
            }
        }

        /** {@code Cipher}'s modes, which xmlsec's {@code XMLCipher} shares. */
        private static void mode(Object constant, Set<CryptoFunction> result) {
            switch (constant.toString()) {
                case "1" -> result.add(CryptoFunction.ENCRYPT);
                case "2" -> result.add(CryptoFunction.DECRYPT);
                case "3" -> result.add(CryptoFunction.ENCAPSULATE);
                case "4" -> result.add(CryptoFunction.DECAPSULATE);
                default -> {
                    // none the API takes
                }
            }
        }

        /** Bouncy Castle's {@code init(boolean, ...)}: {@code true} to encrypt, sign or wrap. */
        private static void forward(ApiSpec api, Object constant, Set<CryptoFunction> result) {
            final boolean forward = Boolean.TRUE.equals(constant) || "1".equals(constant.toString());
            // until the specs say what a flag means in our own terms, the context does
            if ("SignatureContext".equals(api.context().type())) {
                result.add(forward ? CryptoFunction.SIGN : CryptoFunction.VERIFY);
            } else if ("WRAPPING_STATUS".equals(api.context().properties().get("kind"))) {
                result.add(forward ? CryptoFunction.ENCAPSULATE : CryptoFunction.DECAPSULATE);
            } else {
                result.add(forward ? CryptoFunction.ENCRYPT : CryptoFunction.DECRYPT);
            }
        }
    }
}
