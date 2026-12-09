package io.github.aloubyansky.cryptid.reference;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.detection.MethodMatcher;
import com.ibm.engine.detection.ResolvedValue;
import com.ibm.engine.detection.StoreAccess;
import com.ibm.engine.language.IScanContext;
import com.ibm.engine.rule.DetectableParameter;
import com.ibm.engine.rule.DetectionRule;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.MethodDetectionRule;
import com.ibm.engine.rule.Parameter;
import io.github.aloubyansky.cryptid.bytecode.Callers;
import io.github.aloubyansky.cryptid.bytecode.AVal;
import io.github.aloubyansky.cryptid.bytecode.StaticField;
import io.github.aloubyansky.cryptid.bytecode.Analyzer;
import io.github.aloubyansky.cryptid.bytecode.CallIndex;
import io.github.aloubyansky.cryptid.bytecode.CallSite;
import io.github.aloubyansky.cryptid.bytecode.Types;
import io.github.aloubyansky.cryptid.detection.CryptoEventDetector;
import io.github.aloubyansky.cryptid.detection.Loc;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Evaluates sonar-cryptography's detection rules on the call sites of a method, building the same
 * {@link DetectionStore} trees its own engine builds from the AST:
 *
 * <ul>
 *   <li>a root rule matching a call site creates a root store;
 *   <li>detectable parameters turn the argument's possible constant values into values through the
 *       rule's value factory;
 *   <li>a parameter's depending rules are matched against the call sites that created the
 *       argument object, or are invoked on it;
 *   <li>the rule's next rules are matched against call sites invoked on the object the matched
 *       call created, e.g. {@code init} on the {@code Cipher} returned by {@code getInstance}.
 * </ul>
 *
 * <p>Objects are followed within the enclosing method, like sonar-cryptography follows the
 * variable a call is assigned to.
 */
/**
 * The rule-based detection that preceded {@link CryptoEventDetector}, kept in the tests as the
 * reference the spec-based detection is compared with. It matches sonar-cryptography's rules and
 * builds its detection stores.
 */
public final class RuleDetector {

    /**
     * A detection of the rule-based reference.
     *
     * @param loc where to report it
     * @param call the matched call
     * @param store its store tree
     */
    public record RuleFinding(Loc loc, CallSite call, DetectionStore<Object, Loc, Object, Object> store) {}


    private static final int MAX_DEPTH = 8;



    /** Findings of values resolved from callers, collected while processing a method. */
    private List<RuleFinding> resolved = new ArrayList<>();

    /** A detectable argument of a call: the call site and the parameter position. */
    private record Point(CallSite call, int index) {}

    /**
     * While building a store: the detectable arguments seen with several possible values, or
     * {@code null} when not collecting.
     */
    private Map<Point, List<Object>> multiValued;

    /** While building a variant: the value chosen for each multi-valued argument. */
    private Map<Point, Object> chosen = Map.of();

    private final List<IDetectionRule<Loc>> rootRules;
    private final Types types;
    private final String locationPrefix;
    /** Resolves values passed in from callers; {@code null} to resolve within methods only. */
    private final CallIndex callIndex;
    /** Root rules by method name and owner type. */
    private final RuleTable rootTable;

    /**
     * @param rootRules the root detection rules
     * @param types the class hierarchy for matching rules against subtypes
     * @param locationPrefix prepended to source file paths in detection locations, e.g. the
     *     artifact path {@code g/a/v}; empty for none
     * @param callIndex resolves values passed in from callers, possibly in other artifacts;
     *     {@code null} to resolve values within methods only
     */
    public RuleDetector(List<IDetectionRule<Loc>> rootRules, Types types, String locationPrefix, CallIndex callIndex) {
        this.callIndex = callIndex;
        this.rootRules = rootRules;
        this.types = types;
        this.locationPrefix = locationPrefix.isEmpty() ? "" : locationPrefix + "/";
        this.rootTable = new RuleTable(rootRules);
    }

    RuleDetector(List<IDetectionRule<Loc>> rootRules, Types types) {
        this(rootRules, types, "", null);
    }

    public List<RuleFinding> detect(Analyzer.MethodResult method) {
        final IScanContext<Object, Loc> ctx = new ScanContext(locationPrefix + method.sourceFile());
        final List<RuleFinding> findings = new ArrayList<>();
        for (CallSite cs : method.calls()) {
            for (IDetectionRule<Loc> rule : candidates(cs)) {
                if (matchesKeys(rule, cs)) {
                    for (DetectionStore<Object, Loc, Object, Object> store : variants(rule, cs, method, ctx)) {
                        findings.add(new RuleFinding(Loc.of(cs), cs, store));
                    }
                    findings.addAll(resolved);
                    resolved = new ArrayList<>();
                }
            }
        }
        return findings;
    }

    /**
     * Builds the store trees of a match: one per combination of the possible values of its
     * detectable arguments, so that each translation sees one value per argument, as for a value
     * resolved from a caller. A store holding several values for one argument would be
     * translated into one asset with an arbitrary one of them. Up to {@link CryptoEventDetector#MAX_VARIANTS}
     * combinations; more keep the values together in one store. Values resolved from callers are
     * collected once, from the first build.
     */
    private List<DetectionStore<Object, Loc, Object, Object>> variants(
            IDetectionRule<Loc> rule, CallSite cs, Analyzer.MethodResult method, IScanContext<Object, Loc> ctx) {
        multiValued = new LinkedHashMap<>();
        final DetectionStore<Object, Loc, Object, Object> merged = StoreAccess.create(0, rule, ctx);
        process(merged, rule, List.of(cs), method, ctx, 0);
        final Map<Point, List<Object>> points = multiValued;
        multiValued = null;
        long count = 1;
        for (List<Object> values : points.values()) {
            count *= values.size();
        }
        if (points.isEmpty() || count > CryptoEventDetector.MAX_VARIANTS) {
            return List.of(merged);
        }
        final List<Map<Point, Object>> combinations = new ArrayList<>();
        combinations.add(Map.of());
        for (Map.Entry<Point, List<Object>> e : points.entrySet()) {
            final List<Map<Point, Object>> next = new ArrayList<>();
            for (Map<Point, Object> c : combinations) {
                for (Object v : e.getValue()) {
                    final Map<Point, Object> m = new LinkedHashMap<>(c);
                    m.put(e.getKey(), v);
                    next.add(m);
                }
            }
            combinations.clear();
            combinations.addAll(next);
        }
        final List<RuleFinding> fromCallers = resolved;
        resolved = new ArrayList<>();
        final List<DetectionStore<Object, Loc, Object, Object>> stores = new ArrayList<>();
        for (Map<Point, Object> c : combinations) {
            chosen = c;
            final DetectionStore<Object, Loc, Object, Object> store = StoreAccess.create(0, rule, ctx);
            process(store, rule, List.of(cs), method, ctx, 0);
            stores.add(store);
        }
        chosen = Map.of();
        resolved = fromCallers;
        return stores;
    }

    /**
     * The values of a detectable argument to put into the store: the chosen one while building a
     * variant, otherwise all, recording an argument with several.
     */
    private Collection<Object> values(CallSite cs, int index, AVal arg) {
        final Point point = new Point(cs, index);
        final Object v = chosen.get(point);
        if (v != null) {
            return List.of(v);
        }
        if (multiValued != null && arg.consts().size() > 1) {
            multiValued.putIfAbsent(point, List.copyOf(arg.consts()));
        }
        return arg.consts();
    }

    /**
     * The root rules that may match a call site by method name and owner type, which passes the
     * same check as {@link #ownerMayMatch}; their matchers decide.
     */
    private List<IDetectionRule<Loc>> candidates(CallSite cs) {
        return rootTable.candidates(cs.name(), cs.owner().replace('/', '.'), types.supertypeNames(cs.owner()));
    }

    /**
     * Whether a method has a call site that may match a root rule, by method name and owner type:
     * {@link #detect} finds nothing in any other method. Doesn't run the rules' matchers.
     *
     * @param method the method
     * @return {@code true} if {@link #detect} may find something in it
     */
    boolean mayDetect(Analyzer.MethodResult method) {
        for (CallSite cs : method.calls()) {
            if (!candidates(cs).isEmpty()) {
                return true;
            }
        }
        return false;
    }

    /** Whether a rule matches a call site: the owner pre-check, then the rule's matcher. */
    private boolean matches(IDetectionRule<Loc> rule, CallSite cs) {
        return ownerMayMatch(rule, cs) && matchesKeys(rule, cs);
    }

    /** Whether the rule's matcher accepts the call's owner, name and parameter types. */
    private boolean matchesKeys(IDetectionRule<Loc> rule, CallSite cs) {
        return RuleTable.matcher(rule).matchKeys(
                RuleTypes.ofClass(types, cs.owner(), rule.shouldMatchExactTypes()), cs.name(), RuleTypes.ofParameters(types, cs.descriptor()));
    }

    /** A cheap pre-check of the call's owner type against the rule's, before its matcher runs. */
    private boolean ownerMayMatch(IDetectionRule<Loc> rule, CallSite cs) {
        final MethodMatcher<Loc> matcher = RuleTable.matcher(rule);
        if (matcher == null) {
            return false;
        }
        final List<String> owners = matcher.getInvokedObjectTypeStringsSerializable();
        if (owners.contains(MethodMatcher.ANY)) {
            return true;
        }
        final Set<String> names = rule.shouldMatchExactTypes()
                ? Set.of(cs.owner().replace('/', '.'))
                : types.supertypeNames(cs.owner());
        return owners.stream().anyMatch(names::contains);
    }

    private void process(DetectionStore<Object, Loc, Object, Object> store, IDetectionRule<Loc> rule,
            List<CallSite> calls, Analyzer.MethodResult method, IScanContext<Object, Loc> ctx, int depth) {
        for (CallSite cs : calls) {
            final Loc loc = Loc.of(cs);
            final Set<Integer> created = cs.created() < 0 ? Set.of() : Set.of(cs.created());
            if (rule instanceof MethodDetectionRule<Loc> mr) {
                mr.actionFactory().apply(loc).ifPresent(a -> StoreAccess.setAction(store, a));
                follow(store, -1, mr.nextDetectionRules(), created, method, ctx, depth);
                continue;
            }
            final DetectionRule<Loc> dr = (DetectionRule<Loc>) rule;
            if (dr.actionFactory() != null) {
                dr.actionFactory().apply(loc).ifPresent(a -> StoreAccess.setAction(store, a));
            }
            final List<Parameter<Loc>> params = dr.parameters();
            for (int k = 0; k < params.size() && k < cs.args().length; k++) {
                final Parameter<Loc> p = params.get(k);
                final AVal arg = cs.args()[k];
                if (p instanceof DetectableParameter<Loc> dp) {
                    for (Object value : values(cs, k, arg)) {
                        dp.getiValueFactory().apply(new ResolvedValue<>(asRulesRead(value), loc)).ifPresent(v -> {
                            if (dp.getShouldBeMovedUnder().isPresent()) {
                                final int id = dp.getShouldBeMovedUnder().get();
                                final DetectionStore<Object, Loc, Object, Object> sub =
                                        StoreAccess.create(store.getLevel() + 1, rule, ctx);
                                StoreAccess.addValue(sub, id, v);
                                store.attach(id, sub);
                            } else {
                                StoreAccess.addValue(store, dp.getIndex(), v);
                            }
                        });
                    }
                    if (arg.params() != 0 && callIndex != null) {
                        resolveFromCallers(rule, dp, cs, arg.params());
                    }
                }
                follow(store, p.getIndex(), p.getDetectionRules(), arg.createdSites(), method, ctx, depth);
            }
            follow(store, -1, dr.nextDetectionRules(), created, method, ctx, depth);
        }
    }

    /**
     * Resolves a detectable argument that is passed in through parameters of the enclosing method,
     * from the constants its callers pass, possibly in other artifacts. Like sonar-cryptography's
     * hook stores, each resolved value becomes a finding of its own: a store of the same rule
     * holding that value, located at the caller's call site, so the asset is reported where the
     * value is chosen.
     *
     * @param rule the rule of the matched call
     * @param dp the detectable parameter
     * @param cs the matched call
     * @param params the enclosing method's parameters the argument may come from
     */
    private void resolveFromCallers(IDetectionRule<Loc> rule, DetectableParameter<Loc> dp, CallSite cs, long params) {
        final int index = dp.getShouldBeMovedUnder().orElse(dp.getIndex());
        for (Callers.Hit hit : callIndex.resolve(cs.method(), params)) {
            final Callers.Site site = hit.site();
            final Loc at = new Loc(site.file(), site.line(), site.signature(), site.name());
            dp.getiValueFactory().apply(new ResolvedValue<>(asRulesRead(hit.value()), at)).ifPresent(v -> {
                final DetectionStore<Object, Loc, Object, Object> store =
                        StoreAccess.create(0, rule, new ScanContext(site.file()));
                StoreAccess.addValue(store, index, v);
                resolved.add(new RuleFinding(at, cs, store));
            });
        }
    }

    private void follow(DetectionStore<Object, Loc, Object, Object> parent, int index, List<IDetectionRule<Loc>> rules,
            Set<Integer> origins, Analyzer.MethodResult method, IScanContext<Object, Loc> ctx, int depth) {
        if (rules.isEmpty() || depth >= MAX_DEPTH) {
            return;
        }
        for (IDetectionRule<Loc> rule : rules) {
            final DetectionStore<Object, Loc, Object, Object> child = StoreAccess.create(parent.getLevel() + 1, rule, ctx);
            parent.attach(index, child);
            if (origins.isEmpty()) {
                continue;
            }
            final List<CallSite> matched = new ArrayList<>();
            for (CallSite cs : method.calls()) {
                final boolean related = origins.contains(cs.created())
                        || cs.receiver().createdSites().stream().anyMatch(origins::contains);
                if (related && matches(rule, cs)) {
                    matched.add(cs);
                }
            }
            process(child, rule, matched, method, ctx, depth + 1);
        }
    }


    /** A constant as the rules read it: a library's static field by its bare name, as they always got it. */
    private static Object asRulesRead(Object value) {
        return value instanceof StaticField f ? f.name() : value;
    }
}
