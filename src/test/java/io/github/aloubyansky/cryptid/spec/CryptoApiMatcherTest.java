package io.github.aloubyansky.cryptid.spec;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import org.bouncycastle.crypto.engines.AESEngine;
import org.junit.jupiter.api.Test;

import com.ibm.engine.detection.MethodMatcher;
import com.ibm.engine.rule.DetectionRule;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.Parameter;

import io.github.aloubyansky.cryptid.bytecode.Analyzer;
import io.github.aloubyansky.cryptid.bytecode.CallSite;
import io.github.aloubyansky.cryptid.bytecode.MethodResult;
import io.github.aloubyansky.cryptid.detection.DetectionSite;
import io.github.aloubyansky.cryptid.program.JarCache;
import io.github.aloubyansky.cryptid.program.Types;
import io.github.aloubyansky.cryptid.reference.RuleSpecExporter;
import io.github.aloubyansky.cryptid.reference.RuleTable;
import io.github.aloubyansky.cryptid.reference.RuleTypes;
import io.github.aloubyansky.cryptid.reference.SonarCryptographyRules;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.ApiSpec;

/**
 * Checks that the specs match exactly the calls sonar-cryptography's rules match: on every call
 * site of Bouncy Castle's provider JAR (on the test classpath), the API methods matched through
 * {@link CryptoApiMatcher} equal those of all rules, roots and nested ones, whose {@link MethodMatcher}
 * accepts the call. Entries the rules don't have, our additions, aren't compared.
 */
class CryptoApiMatcherTest {

    /** The rules' APIs matching calls that another spec says more about. */
    private static final Set<String> LESS_SPECIFIC = Set.of(
            "org.bouncycastle.crypto.engines.CAST5Engine#<init>()",
            "org.bouncycastle.crypto.engines.GOST28147WrapEngine#<init>(...)",
            "org.bouncycastle.crypto.macs.KMAC#<init>(...)");

    @Test
    void loadsTheShippedSpecs() throws Exception {
        final CryptoApiSpecs specs = CryptoApiSpecs.load();
        // the rules' API methods, and our additions
        final Set<String> rules = new TreeSet<>(SonarCryptographyRules.apiMethods());
        rules.removeAll(SonarCryptographyRules.NO_SUCH_API);
        assertTrue(specs.apis().stream().map(ApiSpec::api).toList().containsAll(rules));
        assertEquals("sonar-cryptography", specs.source().name());
    }

    @Test
    void parameterTypesMatchSubtypes() throws Exception {
        final CryptoApiMatcher matcher = new CryptoApiMatcher(CryptoApiSpecs.load());
        final Types types = new Types(CryptoApiMatcherTest.class.getClassLoader());
        // Bouncy Castle narrowed the parameter to ExtendedDigest; the spec says Digest
        final CallSite cs = new CallSite(0, "m", "X.java", "org/bouncycastle/crypto/digests/ShortenedDigest", "<init>",
                "(Lorg/bouncycastle/crypto/ExtendedDigest;I)V", false, 1, 2);
        assertEquals(List.of("org.bouncycastle.crypto.digests.ShortenedDigest#<init>(org.bouncycastle.crypto.Digest, int)"),
                matcher.match(cs, types).stream().map(ApiSpec::api).toList());
        // primitives must be equal
        final CallSite wide = new CallSite(0, "m", "X.java", "org/bouncycastle/crypto/digests/ShortenedDigest", "<init>",
                "(Lorg/bouncycastle/crypto/ExtendedDigest;J)V", false, 1, 2);
        assertEquals(List.of(), matcher.match(wide, types));
    }

    /** What a call matches is what it says itself: not what its superclass's spec, or one for any signature, would. */
    @Test
    void mostSpecificSpecWins() throws Exception {
        final CryptoApiMatcher matcher = new CryptoApiMatcher(CryptoApiSpecs.load());
        final Types types = new Types(CryptoApiMatcherTest.class.getClassLoader());
        assertEquals(List.of("org.bouncycastle.crypto.macs.KMAC#<init>(int, byte[])"),
                constructor(matcher, types, "org/bouncycastle/crypto/macs/KMAC", "(I[B)V"));
        // any other signature is still matched
        assertEquals(List.of("org.bouncycastle.crypto.macs.KMAC#<init>(...)"),
                constructor(matcher, types, "org/bouncycastle/crypto/macs/KMAC", "(Lorg/bouncycastle/crypto/macs/KMAC;)V"));
        // extends CAST5Engine
        assertEquals(List.of("org.bouncycastle.crypto.engines.CAST6Engine#<init>()"),
                constructor(matcher, types, "org/bouncycastle/crypto/engines/CAST6Engine", "()V"));
        // extends GOST28147WrapEngine
        assertEquals(List.of("org.bouncycastle.crypto.engines.CryptoProWrapEngine#<init>(...)"),
                constructor(matcher, types, "org/bouncycastle/crypto/engines/CryptoProWrapEngine", "()V"));
    }

    private static List<String> constructor(CryptoApiMatcher matcher, Types types, String owner, String descriptor) {
        return matcher.match(new CallSite(0, "m", "X.java", owner, "<init>", descriptor, false, 1, 2), types).stream()
                .map(ApiSpec::api).toList();
    }

    @Test
    void matchesWhatTheRulesMatch() throws Exception {
        final Path bcprov = Path.of(AESEngine.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        final CryptoApiMatcher matcher = new CryptoApiMatcher(CryptoApiSpecs.load());
        final List<IDetectionRule<DetectionSite>> rules = allRules(SonarCryptographyRules.javaRules());
        final RuleTable ruleTable = new RuleTable(rules);
        final Types types = new Types(CryptoApiMatcherTest.class.getClassLoader());
        final Set<String> ruleApis = SonarCryptographyRules.apiMethods();

        final Set<String> lessSpecific = new TreeSet<>();
        int calls = 0;
        int matched = 0;
        final List<String> differences = new ArrayList<>();
        try (JarCache jars = new JarCache()) {
            final Analyzer analyzer = new Analyzer();
            analyzer.addJar(bcprov, jars);
            for (MethodResult m : analyzer.analyze()) {
                for (CallSite cs : m.calls()) {
                    calls++;
                    final Set<String> bySpecs = new TreeSet<>();
                    matcher.match(cs, types).forEach(s -> bySpecs.add(s.api()));
                    // entries the rules don't have are ours, beyond what the rules match
                    bySpecs.retainAll(ruleApis);
                    final Set<String> byRules = byRules(cs, ruleTable, types);
                    // the rules match every spec that accepts the call, ours the most specific
                    if (!bySpecs.isEmpty()) {
                        byRules.stream().filter(a -> !bySpecs.contains(a)).forEach(lessSpecific::add);
                        byRules.removeIf(a -> LESS_SPECIFIC.contains(a) && !bySpecs.contains(a));
                    }
                    if (!bySpecs.isEmpty()) {
                        matched++;
                    }
                    if (!bySpecs.equals(byRules) && differences.size() < 20) {
                        differences.add(cs + ": specs " + bySpecs + ", rules " + byRules);
                    }
                }
            }
        }
        assertTrue(differences.isEmpty(), "specs and rules match differently:\n  " + String.join("\n  ", differences));
        assertEquals(LESS_SPECIFIC, lessSpecific, "rules' APIs a more specific spec took a call from");
        assertTrue(matched > 1000, "call sites matched: " + matched + " of " + calls);
    }

    /**
     * The API methods of all rules whose matcher accepts the call, labelled with the rule's owner
     * the call matched through.
     */
    private static Set<String> byRules(CallSite cs, RuleTable table, Types types) {
        final Set<String> result = new TreeSet<>();
        final String owner = cs.owner().replace('/', '.');
        final Set<String> supertypes = types.supertypeNames(cs.owner());
        for (IDetectionRule<DetectionSite> rule : table.candidates(cs.name(), owner, supertypes)) {
            final MethodMatcher<DetectionSite> m = RuleTable.matcher(rule);
            if (!m.matchKeys(RuleTypes.ofClass(types, cs.owner(), rule.shouldMatchExactTypes()), cs.name(),
                    RuleTypes.ofParameters(types, cs.descriptor()))) {
                continue;
            }
            final String params = RuleSpecExporter.anyParameters(m) ? "(" + CryptoApiSpecs.ANY_PARAMETERS + ")"
                    : "(" + String.join(", ", m.getParameterTypesSerializable()) + ")";
            for (String o : m.getInvokedObjectTypeStringsSerializable()) {
                if (rule.shouldMatchExactTypes() ? o.equals(owner) : supertypes.contains(o)) {
                    result.add(o + "#" + cs.name() + params);
                }
            }
        }
        return result;
    }

    /** All distinct rules reachable from the roots. */
    private static List<IDetectionRule<DetectionSite>> allRules(List<IDetectionRule<DetectionSite>> roots) {
        final Set<IDetectionRule<DetectionSite>> seen = Collections.newSetFromMap(new IdentityHashMap<>());
        final List<IDetectionRule<DetectionSite>> result = new ArrayList<>();
        final Deque<IDetectionRule<DetectionSite>> todo = new ArrayDeque<>(roots);
        while (!todo.isEmpty()) {
            final IDetectionRule<DetectionSite> r = todo.poll();
            if (!seen.add(r)) {
                continue;
            }
            result.add(r);
            if (r instanceof DetectionRule<DetectionSite> dr) {
                for (Parameter<DetectionSite> p : dr.parameters()) {
                    todo.addAll(p.getDetectionRules());
                }
            }
            todo.addAll(r.nextDetectionRules());
        }
        return result;
    }
}
