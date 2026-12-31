package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.function.Supplier;

import io.github.aloubyansky.cryptid.program.CallGraph;
import io.github.aloubyansky.cryptid.program.CalledMethod;
import io.github.aloubyansky.cryptid.program.Calls;
import io.github.aloubyansky.cryptid.program.Program;

/**
 * What is known of the program as of the last round: the methods interpreted, the calls reaching a
 * method, what they give it, and what objects are given. Following values asks here, and doesn't
 * see that artifacts are analyzed apart, nor in rounds: what isn't known yet leaves the question
 * open ({@link KeptResults}).
 *
 * <p>
 * Thread-safe; nothing is interpreted meanwhile, but for a method with an input, which changes nothing
 * others see.
 */
final class Facts {

    private final Program program;
    private final Set<String> analyzedClasses;
    private final CallGraph graph;
    private final ArtifactAnalyses analyses;
    private final KeptResults kept;
    private final FieldsApart fields;
    private final StoresAtCalls stores;
    private final SiteIds siteIds;
    /** method, by its declaring key -> the calls reaching it, in {@link Call#ORDER} */
    private final KeptResults.Answers<List<Call>> calls;
    /** Held by one interpretation with an input at a time: it may go on in several artifacts, holding their locks. */
    private final Object evaluations = new Object();

    Facts(Program program, ArtifactAnalyses analyses, KeptResults kept, FieldsApart fields, StoresAtCalls stores,
            SiteIds siteIds) {
        this.program = program;
        this.analyzedClasses = program.classNames();
        this.graph = program.graph();
        this.analyses = analyses;
        this.kept = kept;
        this.fields = fields;
        this.stores = stores;
        this.siteIds = siteIds;
        this.calls = kept.answers(this::findCalls);
    }

    /** The calls that may run a method, see {@link CallResolver#callsReaching}. */
    List<Call> callsReaching(String method) {
        return reaching(program.calls(), calls::of, method);
    }

    /** The calls to a method, by its declaring key, in {@link Call#ORDER}. */
    List<Call> callsTo(String source) {
        return calls.of(source);
    }

    /**
     * Returns the calls that may run a method: those to it and to the same method declared in its
     * class's supertypes.
     *
     * @param program which calls may run a method
     * @param callsTo the calls reaching a method, by its declaring key
     * @param method {@code owner.name+descriptor}
     * @return the calls, by the method they invoke as {@link Calls#named} orders them, each
     *         group in the order {@code callsTo} gives
     */
    static List<Call> reaching(Calls program, Function<String, List<Call>> callsTo, String method) {
        final List<Call> result = new ArrayList<>();
        for (String source : program.named(method)) {
            for (Call c : callsTo.apply(source)) {
                if (program.mayRun(c.call().receiverTypes(), method)) {
                    result.add(c);
                }
            }
        }
        return result;
    }

    /** The calls to a method in every analyzed artifact, each with its caller's interpretation there. */
    private List<Call> findCalls(String source) {
        final List<Call> found = new ArrayList<>();
        callerKeysByArtifact(source).forEach((artifact, callers) -> {
            final Program.Artifact src = program.artifact(artifact);
            final Map<String, MethodResult> results = kept.of(artifact, callers);
            if (analyses.known(artifact) == null) {
                return;
            }
            for (String key : callers) {
                final MethodResult m = results.get(key);
                if (m == null) {
                    continue;
                }
                for (CallSite cs : m.calls()) {
                    if (analyzedClasses.contains(cs.owner)
                            && program.calls().declared(cs.owner + "." + cs.name + cs.descriptor).equals(source)) {
                        found.add(new Call(m, cs, src == null ? null : src.coordinates(),
                                artifact.isEmpty() ? "" : artifact + "/"));
                    }
                }
            }
        });
        found.sort(Call.ORDER);
        return List.copyOf(found);
    }

    /** The methods calling every copy of a method, by the artifacts containing their class, in the class table's order. */
    private Map<String, List<String>> callerKeysByArtifact(String source) {
        final Set<String> callerKeys = new TreeSet<>();
        for (int id : graph.methods(source)) {
            for (int caller : graph.callers(id)) {
                callerKeys.add(graph.methodKey(caller));
            }
        }
        final Map<String, List<String>> byArtifact = new TreeMap<>(program.classes()::compare);
        for (String key : callerKeys) {
            for (String artifact : program.classes().artifacts(key.substring(0, key.indexOf('.')))) {
                byArtifact.computeIfAbsent(artifact, k -> new ArrayList<>()).add(key);
            }
        }
        return byArtifact;
    }

    /** A call by its site, see {@link CallResolver#callAt}. */
    Call callAt(int site) {
        final String artifact = siteIds.artifactOf(site);
        // asked for even if interpreted already, for what it returned: only what's asked for is kept
        final String method = siteIds.methodOf(site);
        final MethodResult m = kept.of(artifact, List.of(method)).get(method);
        if (m != null) {
            for (CallSite cs : m.calls()) {
                if (cs.id() == site) {
                    return new Call(m, cs, program.artifact(artifact).coordinates(), artifact + "/");
                }
            }
        }
        return null;
    }

    /** Methods with those their values depend on, see {@link CallResolver#closure}. */
    MethodResult.Closure closure(String artifact, Set<String> methods) {
        final Map<String, MethodResult> done = kept.of(artifact, methods);
        if (!done.keySet().containsAll(methods)) {
            return new MethodResult.Closure(List.of(), 0, 0);
        }
        final Analyzer analyzer = analyses.of(artifact);
        final MethodResult.Closure closure;
        synchronized (analyzer) {
            closure = analyzer.closureResults(methods);
        }
        // the interpretations callers are found in
        final List<MethodResult> found = new ArrayList<>(closure.methods().size());
        for (MethodResult m : closure.methods()) {
            found.add(kept.kept(artifact, m));
        }
        return new MethodResult.Closure(found, closure.failedMethods(), closure.unknownOriginReads());
    }

    /**
     * What a caller's call gives the parameters of the method it calls, the enum constants it passes
     * named by their fields.
     *
     * @param site the call
     * @param params the parameters asked about, one bit each
     * @return each different input, or {@code null} if it gives none of them constants, or too many
     */
    List<List<Object>> inputs(Site site, long params) {
        final String artifact = pathOf(site);
        final MethodResult caller = artifact == null || site.index() < 0 ? null
                : kept.of(artifact, List.of(site.callerMethod())).get(site.callerMethod());
        if (caller != null) {
            for (CallSite cs : caller.calls()) {
                if (cs.index == site.index()) {
                    return inputs(artifact, cs, params);
                }
            }
        }
        return null;
    }

    /** {@link #inputs(Site, long)}, for a call of an artifact's method interpreted with an input. */
    List<List<Object>> inputs(String artifact, CallSite call, long params) {
        final Analyzer analyzer = analyses.known(artifact);
        if (analyzer == null) {
            return null;
        }
        synchronized (evaluations) {
            synchronized (analyzer) {
                return analyzer.combinations(call.args, params);
            }
        }
    }

    /**
     * The calls a method makes with an input. One at a time, since it may go on in several artifacts,
     * holding their locks.
     *
     * @return the calls, or {@code null} if it can't be interpreted, or isn't yet
     */
    List<CallSite> callsGiven(String artifact, String method, MethodInput input) {
        if (!kept.of(artifact, List.of(method)).containsKey(method)) {
            return null;
        }
        final Analyzer analyzer = analyses.known(artifact);
        if (analyzer == null) {
            return null;
        }
        synchronized (evaluations) {
            return analyzer.callsGiven(method, input);
        }
    }

    /** The path of a site's artifact, or {@code null} if it isn't analyzed. */
    String pathOf(Site site) {
        final Program.Artifact a = site.artifact() == null ? null : program.artifact(site.artifact().path());
        return a == null ? null : a.path();
    }

    /** The calls a method makes, given objects, or {@code null} if it can't be interpreted. */
    List<CallSite> callsGiven(String artifact, String method, GivenObjects input) {
        return analyses.of(artifact).callsGiven(method, input);
    }

    /** The objects a value is, by class, in a method given some itself, see {@link Analyzer#objectsOf}. */
    Map<String, Set<Integer>> objectsOf(String artifact, AVal value, GivenObjects given) {
        return analyses.of(artifact).objectsOf(value, given);
    }

    /** Whose fields a method reads, see {@link Analyzer#fieldsOf}. */
    MethodInterpreter.GivenOnes fieldsOf(String artifact, String method) {
        return analyses.of(artifact).fieldsOf(method);
    }

    /** A method as last interpreted. */
    MethodResult result(String artifact, String method) {
        return analyses.of(artifact).result(method);
    }

    /** The artifact a call is in, or {@code null} if it isn't analyzed. */
    String artifactOf(CallSite call) {
        final String artifact = siteIds.artifactOf(call.id());
        return analyses.known(artifact) == null ? null : artifact;
    }

    /** Asks what interprets methods with inputs, one thread at a time. */
    <T> T oneAtATime(Supplier<T> question) {
        synchronized (evaluations) {
            return question.get();
        }
    }

    /** A field read on a method's receiver, as a call to it sees it, see {@link CallResolver#inCaller}. */
    Set<AVal.StoredParam> inCaller(AVal.StoredParam stored, Call call) {
        return analyses.of(call.path()).onReceiver(stored, call.call(), call.caller().method());
    }

    /** What an object is given, see {@link CallResolver#givenTo}. */
    ObjectSetup givenTo(AVal.StoredParam stored, int object) {
        fields.needGivers(stored);
        // by method first: sites are numbered as threads get to their methods
        return stores.givenTo(stored, object, Comparator.comparing(ProgramHeap.Giver::method)
                .thenComparing(g -> g.at() == ProgramHeap.NOT_CHOSEN ? "" : siteIds.methodOf(g.at()))
                .thenComparingInt(ProgramHeap.Giver::at));
    }

    /** What a map looked up by a key that isn't known may give, see {@link CallResolver#rows}. */
    List<AVal.Ref> rows(String artifact, AVal.PendingKey key) {
        return analyses.of(artifact).rows(key);
    }

    /** The methods making calls, see {@link CallResolver#methodsCalling}. */
    <K> Map<K, Set<String>> methodsCalling(String artifact, Map<K, Predicate<CalledMethod>> tests) {
        final Analyzer analyzer = analyses.of(artifact);
        synchronized (analyzer) {
            return analyzer.methodsCalling(tests);
        }
    }

    /** The analyzer of an artifact of the program, its classes read if they aren't yet. */
    Analyzer analyzer(String artifact) {
        return analyses.of(artifact);
    }

    /** The method a site is in, {@code owner.name+descriptor}. */
    String methodOf(int site) {
        return siteIds.methodOf(site);
    }
}
