package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.function.Supplier;

import io.github.aloubyansky.cryptid.Limit;
import io.github.aloubyansky.cryptid.program.CallGraph;
import io.github.aloubyansky.cryptid.program.CalledMethod;
import io.github.aloubyansky.cryptid.program.Calls;
import io.github.aloubyansky.cryptid.program.JarModels;
import io.github.aloubyansky.cryptid.program.Program;

/**
 * What is known of the program as of the last round: the methods interpreted, the calls reaching a
 * method, what they give it, and what objects are given. Following values asks here, and doesn't
 * see that the program is interpreted in rounds: what isn't known yet leaves the question open
 * ({@link KeptResults}).
 *
 * <p>
 * Thread-safe; nothing is interpreted meanwhile, but for a method with an input, which changes nothing
 * others see.
 */
final class Facts {

    private final Program program;
    private final Set<String> analyzedClasses;
    private final CallGraph graph;
    private final Analyzer analyzer;
    private final KeptResults kept;
    private final FieldsApart fields;
    private final StoresAtCalls stores;
    /** method, by its declaring key -> the calls reaching it, in {@link Call#ORDER} */
    private final KeptResults.Answers<List<Call>> calls;
    /** Methods of classes several JARs have, for each JAR but the first. */
    private final Map<CopyKey, Copy> copies = new ConcurrentHashMap<>();

    /** A method, {@code owner.name+descriptor}, in an artifact's copy of its class. */
    private record CopyKey(String artifact, String method) {
    }

    /** The interpretation of a method, and the same for another JAR's copy of it. */
    private record Copy(MethodResult of, MethodResult result) {
    }

    Facts(Program program, Analyzer analyzer, KeptResults kept, FieldsApart fields, StoresAtCalls stores) {
        this.program = program;
        this.analyzedClasses = program.classNames();
        this.graph = program.graph();
        this.analyzer = analyzer;
        this.kept = kept;
        this.fields = fields;
        this.stores = stores;
        this.calls = kept.answers(this::findCalls);
    }

    /** The calls that may run a method, see {@link CallResolver#callsReaching}. */
    List<Call> callsReaching(String method) {
        return reaching(program.calls(), calls::of, method);
    }

    /** Asks a part of a question, see {@link KeptResults#ask}: empty if it has no answer yet. */
    <T> Optional<T> ask(Supplier<T> question) {
        return kept.ask(question);
    }

    /** Says that the question asked has no answer yet, see {@link KeptResults#leaveOpen}. */
    void leaveOpen() {
        kept.leaveOpen();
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

    /** The calls to a method, one in a class with several copies in each artifact that has one. */
    private List<Call> findCalls(String source) {
        final List<Call> found = new ArrayList<>();
        final Set<String> callers = callerKeys(source);
        final Map<String, MethodResult> results = kept.of(callers);
        for (String key : callers) {
            final MethodResult m = results.get(key);
            if (m == null) {
                continue;
            }
            List<String> artifacts = null;
            for (int i = 0; i < m.calls().size(); i++) {
                final CallSite cs = m.calls().get(i);
                if (analyzedClasses.contains(cs.owner)
                        && program.calls().declared(cs.owner + "." + cs.name + cs.descriptor).equals(source)) {
                    if (artifacts == null) {
                        artifacts = program.classes().artifacts(owner(key));
                    }
                    for (String artifact : artifacts) {
                        final MethodResult in = in(artifact, artifacts, m);
                        found.add(call(in, in.calls().get(i), artifact));
                    }
                }
            }
        }
        found.sort(Call.ORDER);
        return List.copyOf(found);
    }

    /**
     * A method as an artifact has it. Must be one of its own where several have the class: following objects tells calls apart
     * by identity, so what's done in one JAR's copy would be taken for done in another's, and be reported for one only.
     *
     * @param artifacts those having the method's class
     */
    private MethodResult in(String artifact, List<String> artifacts, MethodResult m) {
        if (artifacts.size() < 2 || artifacts.get(0).equals(artifact)) {
            return m;
        }
        return copies.compute(new CopyKey(artifact, m.method()), (k, known) -> known != null && known.of() == m ? known
                : new Copy(m, new MethodResult(m.className(), m.method(), m.sourceFile(),
                        m.calls().stream().map(CallSite::copy).toList(), m.returned())))
                .result();
    }

    private Call call(MethodResult caller, CallSite call, String artifact) {
        final Program.Artifact a = program.artifact(artifact);
        return new Call(caller, call, a == null ? null : a.coordinates(), artifact.isEmpty() ? "" : artifact + "/");
    }

    private static String owner(String method) {
        return method.substring(0, method.indexOf('.'));
    }

    /** The methods calling a method, sorted. */
    private Set<String> callerKeys(String source) {
        final Set<String> keys = new TreeSet<>();
        for (int id : graph.methods(source)) {
            for (int caller : graph.callers(id)) {
                keys.add(graph.methodKey(caller));
            }
        }
        return keys;
    }

    /** A call by its site, see {@link CallResolver#callAt}. */
    Call callAt(int site) {
        // asked for even if interpreted already, for what it returned: only what's asked for is kept
        final String method = analyzer.methodOf(site);
        final MethodResult m = kept.of(method);
        if (m != null) {
            for (CallSite cs : m.calls()) {
                if (cs.id() == site) {
                    return call(m, cs, program.classes().artifacts(owner(method)).get(0));
                }
            }
        }
        return null;
    }

    /** A method, see {@link CallResolver#method}. */
    MethodResult method(String artifact, String method) {
        final MethodResult m = kept.of(method);
        return m == null || m.method().isEmpty() ? null : in(artifact, program.classes().artifacts(owner(method)), m);
    }

    /** Methods with those their values depend on, see {@link CallResolver#closure}. */
    MethodResult.Closure closure(String artifact, Set<String> methods) {
        if (!kept.of(methods).keySet().containsAll(methods)) {
            return new MethodResult.Closure(List.of(), Set.of(), 0, 0);
        }
        final JarModels models = models(artifact);
        final MethodResult.Closure closure;
        synchronized (models) {
            closure = analyzer.closureResults(methods, models);
        }
        // the interpretations callers are found in
        final List<MethodResult> found = new ArrayList<>(closure.methods().size());
        for (MethodResult m : closure.methods()) {
            found.add(in(artifact, program.classes().artifacts(owner(m.method())), kept.kept(m)));
        }
        return new MethodResult.Closure(found, closure.names(), closure.failedMethods(), closure.unknownOriginReads());
    }

    /** An artifact's classes, to be used by one thread at a time. */
    private JarModels models(String artifact) {
        return program.models(program.artifact(artifact).jar());
    }

    /**
     * What a caller's call gives the parameters of the method it calls, the enum constants it passes
     * named by their fields.
     *
     * @param site the call
     * @param params the parameters asked about, one bit each
     * @param reached receives the limit on them, if they're too many
     * @return each different input, or {@code null} if it gives none of them constants, or too many
     */
    List<List<Object>> inputs(Site site, long params, Set<Limit> reached) {
        final MethodResult caller = site.index() < 0 ? null : kept.of(site.callerMethod());
        if (caller != null) {
            for (CallSite cs : caller.calls()) {
                if (cs.index == site.index()) {
                    return inputs(cs, params, reached);
                }
            }
        }
        return null;
    }

    /** {@link #inputs(Site, long, Set)}, for a call of a method interpreted with an input. */
    List<List<Object>> inputs(CallSite call, long params, Set<Limit> reached) {
        return analyzer.combinations(call.args, params, call.method(), reached);
    }

    /** The analysis's limits. */
    LimitMeter limits() {
        return analyzer.limits();
    }

    /** The calls a method makes with an input, or {@code null} if it can't be interpreted, or isn't yet. */
    List<CallSite> callsGiven(String method, MethodInput input, Set<Limit> reached) {
        return kept.of(method) == null ? null : analyzer.callsGiven(method, input, reached);
    }

    /** The calls a method makes, given objects, or {@code null} if it can't be interpreted. */
    List<CallSite> callsGiven(String method, GivenObjects input, Set<Limit> reached) {
        return analyzer.callsGiven(method, input, reached);
    }

    /** The objects a value is, by class, in a method given some itself, see {@link Analyzer#objectsOf}. */
    Map<String, Set<AVal.Alloc>> objectsOf(AVal value, GivenObjects given) {
        return analyzer.objectsOf(value, given);
    }

    /** The objects a value is, each as it was returned and looked up, see {@link HeapView#eachOf}. */
    Map<String, Set<AVal.Alloc>> eachOf(AVal value, String method, GivenObjects given) {
        return analyzer.eachOf(value, method, given);
    }

    /** Whose fields a method reads, see {@link Analyzer#fieldsOf}. */
    MethodInterpreter.GivenOnes fieldsOf(String method) {
        return analyzer.fieldsOf(method);
    }

    /** A method as last interpreted. */
    MethodResult result(String method) {
        return analyzer.result(method);
    }

    /** What an object is given, see {@link CallResolver#givenTo}. */
    ObjectSetup givenTo(AVal.StoredParam stored, int object) {
        fields.needGivers(stored);
        // by method first: sites are numbered as their methods are interpreted
        return stores.givenTo(stored, object, Comparator.comparing(ProgramHeap.Giver::method)
                .thenComparing(g -> g.at() == ProgramHeap.NOT_CHOSEN ? "" : analyzer.methodOf(g.at()))
                .thenComparingInt(ProgramHeap.Giver::at));
    }

    /** What a map looked up by a key that isn't known may give, see {@link CallResolver#rows}. */
    List<AVal.Ref> rows(AVal.PendingKey key) {
        return analyzer.rows(key);
    }

    /** The methods making calls, see {@link CallResolver#methodsCalling}. */
    <K> Map<K, Set<String>> methodsCalling(String artifact, Map<K, Predicate<CalledMethod>> tests) {
        final JarModels models = models(artifact);
        synchronized (models) {
            return models.methodsCalling(tests);
        }
    }
}
