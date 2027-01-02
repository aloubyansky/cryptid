package io.github.aloubyansky.cryptid.bytecode;

import java.lang.constant.ClassDesc;
import java.lang.constant.MethodTypeDesc;
import java.util.ArrayList;
import java.util.Collection;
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
import io.github.aloubyansky.cryptid.bytecode.MethodInterpreter.GivenOnes;
import io.github.aloubyansky.cryptid.program.CallGraph;
import io.github.aloubyansky.cryptid.program.CalledMethod;
import io.github.aloubyansky.cryptid.program.Calls;
import io.github.aloubyansky.cryptid.program.Hierarchy;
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
final class Facts implements Interpreted {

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

    /**
     * The methods a call may run, each as the JAR has it whose copy of its class the caller's JAR sees.
     *
     * @param types the classes of the objects it's called on, {@code null} if they aren't known
     */
    List<Target> targets(Call call, Set<String> types) {
        final CallSite cs = call.call();
        final String prefix = call.prefix();
        final Hierarchy.View view = prefix.isEmpty() ? program.classes().view(List.of())
                : program.artifact(prefix.substring(0, prefix.length() - 1)).view();
        final Collection<String> methods = methodsRun(cs, types, view);
        final List<Target> result = new ArrayList<>(methods.size());
        for (String m : methods) {
            final String artifact = view.artifactOf(owner(m));
            final MethodResult found = artifact == null ? null : method(artifact, m);
            if (found != null) {
                final Program.Artifact a = program.artifact(artifact);
                result.add(new Target(found, a == null ? null : a.coordinates(), artifact.isEmpty() ? "" : artifact + "/"));
            }
        }
        return result;
    }

    private Collection<String> methodsRun(CallSite cs, Set<String> types, Hierarchy.View view) {
        final String member = cs.name + cs.descriptor;
        if (types != null) {
            final Set<String> result = new TreeSet<>();
            for (String t : types) {
                final String m = Calls.runOn(view, t, member);
                if (m != null) {
                    result.add(m);
                }
            }
            return result;
        }
        final String named = cs.owner + "." + member;
        if (!Callee.isVirtual(cs)) {
            return List.of(program.calls().declared(named));
        }
        final String declared = program.calls().declared(named);
        return Calls.runsNamed(view, declared) ? List.of(declared) : program.calls().runBy(named);
    }

    @Override
    public <T> Optional<T> ask(Supplier<T> question) {
        return kept.ask(question);
    }

    @Override
    public void leaveOpen() {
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

    @Override
    public LimitMeter limits() {
        return analyzer.limits();
    }

    @Override
    public List<CallSite> callsGiven(String method, MethodInput input, Set<Limit> reached) {
        return kept.of(method) == null ? null : analyzer.callsGiven(method, input, reached);
    }

    @Override
    public Set<Object> constantsOf(AVal value) {
        return analyzer.constantsOf(value);
    }

    /** The objects a value is, by class, in a method given some itself, see {@link Analyzer#objectsOf}. */
    @Override
    public Map<String, Set<AVal.Alloc>> objectsOf(AVal value, MethodInput given) {
        return analyzer.objectsOf(value, given);
    }

    /** The objects a value is, each as it was returned and looked up, see {@link HeapView#eachOf}. */
    @Override
    public Map<String, Set<AVal.Alloc>> eachOf(AVal value, String method, MethodInput given) {
        return analyzer.eachOf(value, method, given);
    }

    /** Whose fields a method reads, see {@link Analyzer#fieldsOf}. */
    GivenOnes fieldsOf(String method) {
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

    @Override
    public GivenOnes objectsUsed(String method) {
        return objectsCallsUse(method).or(fieldsOf(method));
    }

    /** The objects given to a method that its calls into analyzed code are on, or pass on. */
    GivenOnes objectsCallsUse(String method) {
        final MethodResult result = result(method);
        boolean self = false;
        long params = 0;
        for (CallSite cs : result == null ? List.<CallSite> of() : result.calls()) {
            // what's asked about comes from what a call returns
            if (cs.descriptor.endsWith(")V") || !analyzedClasses.contains(cs.owner)) {
                continue;
            }
            self |= !cs.isStatic && cs.receiver.mayBeThis();
            params |= cs.isStatic ? 0 : cs.receiver.params();
            for (AVal a : cs.args) {
                self |= a.mayBeThis();
                params |= a.params();
            }
        }
        return new GivenOnes(self, params == 0 ? 0 : params & objectParameters(method));
    }

    /** The parameters of a method objects with methods of their own are passed for, one bit each. */
    private static long objectParameters(String method) {
        long result = 0;
        final List<ClassDesc> types = MethodTypeDesc.ofDescriptor(method.substring(method.indexOf('('))).parameterList();
        for (int p = 0; p < types.size() && p < AVal.MAX_PARAMS; p++) {
            final ClassDesc t = types.get(p);
            if (t.isClassOrInterface() && !t.descriptorString().equals("Ljava/lang/String;")) {
                result |= 1L << p;
            }
        }
        return result;
    }
}
