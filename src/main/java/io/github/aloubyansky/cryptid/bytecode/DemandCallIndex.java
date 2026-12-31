package io.github.aloubyansky.cryptid.bytecode;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.BiPredicate;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.function.Supplier;

import io.github.aloubyansky.cryptid.program.CallGraph;
import io.github.aloubyansky.cryptid.program.CalledMethod;
import io.github.aloubyansky.cryptid.program.Calls;
import io.github.aloubyansky.cryptid.program.ClassInfo;
import io.github.aloubyansky.cryptid.program.Hierarchy;
import io.github.aloubyansky.cryptid.program.Program;
import io.github.aloubyansky.cryptid.util.Parallel;

/**
 * Resolves the values of a method's parameters from its callers, finding the callers in the call
 * graph and interpreting them on demand: in each artifact containing a caller's class, the
 * closure of the callers asked about there ({@link Analyzer#closure}), which gives them the values
 * interpreting the whole artifact would. The call sites found are those interpreting every method
 * of every artifact gives, which the tests check against an index of them; but only the callers
 * asked about are interpreted.
 *
 * <p>
 * Asking and interpreting take turns. A question ({@link #ask}) is answered from what is
 * interpreted; one needing a method that isn't has no answer yet, and the method is noted. {@link
 * #round} then interprets all methods noted, with what they depend on, and the questions left open
 * are asked again. While questions are asked nothing is interpreted, so what they read is final,
 * and the same whatever else is asked.
 *
 * <p>
 * Thread-safe, for questions asked by several threads. Interpretations, and the classes of the artifacts interpreted in, are
 * kept for
 * the life of the index.
 */
public final class DemandCallIndex implements CallResolver {

    private final Program program;
    private final Set<String> analyzedClasses;
    private final Hierarchy hierarchy;
    private final CallGraph graph;

    /** declaring method key -> the call sites reaching it, in {@link Callers#SITE_ORDER} */
    private final Map<String, List<Callers.Site>> sites = new ConcurrentHashMap<>();
    /** method, by its declaring key -> the calls reaching it, with their callers' analyses */
    private final Map<String, List<Callers.Call>> calls = new ConcurrentHashMap<>();
    /** artifact path -> method key -> its interpretation there */
    private final Map<String, Map<String, Analyzer.MethodResult>> interpreted = new ConcurrentHashMap<>();
    /** artifact path -> latest {@link ObjectCalls} built over its interpreted methods */
    private final Map<String, CachedObjects> objectCalls = new ConcurrentHashMap<>();
    /** artifact path -> its analyzer, as workers drive it */
    private final Map<String, Workers.Site> analyses = new ConcurrentHashMap<>();
    /** Interprets in the sites, in rounds. */
    private final Workers workers = new Workers();
    /** artifact path -> its methods that questions need and that aren't interpreted yet, for the next round */
    private final Map<String, Set<String>> missing = new ConcurrentHashMap<>();
    /** Whether the question a thread is asking needs a method not interpreted yet. */
    private final ThreadLocal<boolean[]> open = ThreadLocal.withInitial(() -> new boolean[1]);
    /** What {@link #sites} and {@link #calls} would have with a caller not interpreted yet left out: until the next round. */
    private final Map<String, List<Callers.Site>> openSites = new ConcurrentHashMap<>();
    private final Map<String, List<Callers.Call>> openCalls = new ConcurrentHashMap<>();
    /** method of an artifact -> its summary as published to readers in other artifacts */
    private final Map<Node, Published<ExternalReturns.Summary>> published = new ConcurrentHashMap<>();
    /** static field of an artifact -> its value as published to readers in other artifacts */
    private final Map<Node, Published<AVal.Passed>> publishedFields = new ConcurrentHashMap<>();
    private final AtomicLong summarized = new AtomicLong();
    /** The calls whose order is recorded, as an artifact sees them, see {@link Analyzer#recordOrderOf}. */
    private final Function<Program.Artifact, Predicate<CallSite>> orderOf;
    /** Held by one evaluation of selected constants at a time, see {@link #evaluate}. */
    private final Object evaluations = new Object();
    /** What callers' objects decide. */
    private final GivenValues givenValues;
    private final AtomicLong nanos = new AtomicLong();
    private final LongAdder otherWays = new LongAdder();
    private final SiteIds siteIds = new SiteIds();
    /** What the program's objects hold, as of the last round; not read yet. */
    private final ProgramHeap heap = new ProgramHeap();
    private final StoresAtCalls storesAtCalls;
    /** Whether a method of an artifact may run, by the artifact's path and the method's key. */
    private final BiPredicate<String, String> runs;
    /** The fields read that are to be told apart by object. */
    private final Set<String> readApart = ConcurrentHashMap.newKeySet();
    /**
     * Those of them that hold several constants, or one and something unknown, which may be of
     * different objects: for the others, there's nothing to tell apart.
     */
    private final Set<String> worthTellingApart = ConcurrentHashMap.newKeySet();
    /**
     * Those of these decided once they were known to be: a question only takes such an answer, so that
     * it's the same whatever was asked before.
     */
    private final Set<String> decided = ConcurrentHashMap.newKeySet();
    /** Whether questions asked since the last round wait for a field to be told apart. */
    private final AtomicBoolean fieldsAsked = new AtomicBoolean();
    /** Those of them it's known of what's stored into which object -> whether that's all. */
    private final Map<String, Boolean> toldApart = new ConcurrentHashMap<>();
    /** Methods interpreting was asked for to know that. */
    private final Set<StoresAtCalls.Method> askedToTellApart = new HashSet<>();
    /** Fields questions ask who gives their values for -> whether all that may is interpreted. */
    private final Map<String, Boolean> asked = new ConcurrentHashMap<>();
    private int rounds;

    /**
     * Creates an index over a program.
     *
     * @param program the program, open for as long as the index is asked
     * @param orderOf the calls whose order in their method is recorded ({@link CallSite#ordered}),
     *        as an artifact sees them; {@code null} for an artifact for none. Asked once per
     *        artifact, and what it gives by one thread at a time.
     * @param runs whether a method may run, by its artifact's path and its key, {@code
     *        owner.name+descriptor}: true for all if that isn't known. What one that doesn't stores
     *        isn't taken for what an object one that does reads holds.
     */
    public DemandCallIndex(Program program, Function<Program.Artifact, Predicate<CallSite>> orderOf,
            BiPredicate<String, String> runs) {
        this.program = program;
        this.analyzedClasses = program.classNames();
        this.hierarchy = program.classes();
        this.graph = program.graph();
        this.orderOf = orderOf;
        this.storesAtCalls = new StoresAtCalls(heap, program.calls(), graph, this::fieldWriters,
                m -> runs.test(m.artifact(), m.name()));
        this.runs = runs;
        this.givenValues = new GivenValues(this, program.calls(), analyzedClasses);
    }

    @Override
    public <K> Map<K, Set<String>> methodsCalling(String artifact, Map<K, Predicate<CalledMethod>> tests) {
        final Analyzer analyzer = analyzer(artifact);
        synchronized (analyzer) {
            return analyzer.methodsCalling(tests);
        }
    }

    @Override
    public Closure closure(String artifact, Set<String> methods) {
        final Map<String, Analyzer.MethodResult> done = interpreted(artifact, methods);
        if (!done.keySet().containsAll(methods)) {
            return new Closure(List.of(), 0, 0);
        }
        final Analyzer analyzer = analyzer(artifact);
        final Closure closure;
        synchronized (analyzer) {
            closure = analyzer.closureResults(methods);
        }
        // the interpretations callers are found in, not equal ones another round may have made since:
        // a value's route is calls of theirs, compared by identity
        final List<Analyzer.MethodResult> kept = new ArrayList<>(closure.methods().size());
        for (Analyzer.MethodResult m : closure.methods()) {
            kept.add(done.merge(m.method(), m, (known, latest) -> known == EMPTY ? latest : known));
        }
        return new Closure(kept, closure.failedMethods(), closure.unknownOriginReads());
    }

    /** Has the program's objects hold what the methods interpreted in a round store. */
    private void fillHeap() {
        final List<String> artifacts = new ArrayList<>(analyses.keySet());
        Collections.sort(artifacts);
        for (String a : artifacts) {
            final Analyzer analyzer = analyses.get(a).analyzer;
            storesAtCalls.add(a, analyzer.objects(), analyzer.takeLatest());
        }
        storesAtCalls.settle();
    }

    /**
     * Finds out which objects hold what of the fields read, once nothing is left to interpret: has the
     * methods interpreted that may store into them, and what reads them once it's known.
     *
     * @return whether there's something to interpret again
     */
    private boolean tellApart() {
        final Set<String> changed = heap.takeChanged();
        final Map<String, Set<String>> toAsk = new TreeMap<>();
        final List<String> tell = new ArrayList<>();
        for (String field : new TreeSet<>(readApart)) {
            if (!worthTellingApart.contains(field)) {
                // Must be decided here, with nothing left to interpret, not when it's read: what it holds
                // may still grow then, and what's given for it once stays
                if (toldApart.putIfAbsent(field, false) == null) {
                    tell.add(field);
                }
                continue;
            }
            final StoresAtCalls.Open open = storesAtCalls.open(field);
            boolean all = open.unseen().isEmpty();
            boolean asked = false;
            for (StoresAtCalls.Method m : open.missing()) {
                if (askedToTellApart.add(m)) {
                    toAsk.computeIfAbsent(m.artifact(), k -> new TreeSet<>()).add(m.name());
                }
                if (toAsk.getOrDefault(m.artifact(), Set.of()).contains(m.name())) {
                    asked = true;
                } else {
                    // it was asked for, and there's nothing to interpret
                    all = false;
                }
            }
            if (!asked) {
                final Boolean before = toldApart.put(field, all);
                decided.add(field);
                if (before == null || before != all || changed.contains(field)) {
                    tell.add(field);
                }
            }
        }
        for (String field : new TreeSet<>(asked.keySet())) {
            if (!asked.get(field)) {
                boolean waits = false;
                for (StoresAtCalls.Method m : storesAtCalls.open(field, true).missing()) {
                    if (askedToTellApart.add(m)) {
                        toAsk.computeIfAbsent(m.artifact(), k -> new TreeSet<>()).add(m.name());
                    }
                    waits |= toAsk.getOrDefault(m.artifact(), Set.of()).contains(m.name());
                }
                asked.put(field, !waits);
            }
        }
        toAsk.forEach((artifact, methods) -> {
            final Workers.Site site = site(artifact);
            if (site != null) {
                workers.post(site, () -> site.analyzer.ask(methods));
            }
        });
        if (!tell.isEmpty()) {
            for (Workers.Site site : analyses.values()) {
                workers.post(site, () -> site.analyzer.heldChanged(tell));
            }
        }
        return !toAsk.isEmpty() || !tell.isEmpty();
    }

    /** The methods storing into a field, in every artifact. */
    private List<StoresAtCalls.Method> fieldWriters(String field) {
        final List<StoresAtCalls.Method> result = new ArrayList<>();
        for (Program.Artifact a : program.artifacts()) {
            for (String m : program.models(a.jar()).fieldWriters(field)) {
                result.add(new StoresAtCalls.Method(a.path(), m));
            }
        }
        return result;
    }

    @Override
    public Given givenTo(AVal.StoredParam stored, int object) {
        for (String field : storesAtCalls.fieldsStoring(stored.method(), stored.index())) {
            if (!asked.computeIfAbsent(field, k -> false)) {
                fieldsAsked.set(true);
                open.get()[0] = true;
            }
        }
        // by method first: sites are numbered as threads get to their methods
        return storesAtCalls.givenTo(stored, object, Comparator.comparing(ProgramHeap.Giver::method)
                .thenComparing(g -> g.at() == ProgramHeap.NOT_CHOSEN ? "" : siteIds.methodOf(g.at()))
                .thenComparingInt(ProgramHeap.Giver::at));
    }

    /** What the program's objects hold, as of the last round. */
    ProgramHeap heap() {
        return heap;
    }

    /** What applies the stores, which says what the heap may lack. */
    StoresAtCalls storesAtCalls() {
        return storesAtCalls;
    }

    /** The method a site is in, {@code owner.name+descriptor}. */
    String methodOf(int site) {
        return siteIds.methodOf(site);
    }

    /** The analyzer of an artifact of the program, its classes read if they aren't yet. */
    Analyzer analyzer(String artifact) {
        final Workers.Site site = site(artifact);
        if (site == null) {
            throw new IllegalArgumentException("Not an artifact of the program: " + artifact);
        }
        return site.analyzer;
    }

    @Override
    public List<Callers.Hit> resolve(String method, long params, String on, Flow.Gaps gaps) {
        return Callers.resolve(program.calls(), this::sitesOf, method, params, on, gaps, otherWays);
    }

    @Override
    public Callers.Selected select(String method, long selectors, Set<Object> consts, boolean open, CallSite call, int arg,
            String artifact) {
        if (call.index < 0) {
            return Callers.select(program.calls(), this::sitesOf, method, selectors, consts, open);
        }
        return Callers.select(program.calls(), this::sitesOf, method, selectors, consts, open,
                (top, params, below) -> evaluate(top, params, below, artifact, method, call.index, arg), otherWays);
    }

    @Override
    public AVal given(CallSite call, int arg) {
        final String artifact = siteIds.artifactOf(call.id());
        final Analyzer analyzer = analyzerOf(artifact);
        if (analyzer == null) {
            return call.args()[arg];
        }
        // its interpretations may go on in other artifacts, holding their locks
        synchronized (evaluations) {
            return givenValues.value(analyzer, call, arg);
        }
    }

    /**
     * What a caller's constants give the argument of a call: the methods from the one the caller
     * calls down to the call's interpreted with the constants each is passed, one evaluation at a
     * time, since an evaluation interprets in several artifacts, holding their locks.
     *
     * @return the constants, or {@code null} if not evaluated: a caller or a call on the way passes
     *         more than constants, a method can't be interpreted, or there are too many combinations
     */
    private Callers.Evaluated evaluate(Callers.Site top, long params, List<Callers.Link> below, String artifact, String method,
            int index, int arg) {
        synchronized (evaluations) {
            // the constants the caller passes, enum constants named by their fields
            final String topArtifact = pathOf(top);
            if (topArtifact == null || top.index() < 0) {
                return null;
            }
            final Analyzer.MethodResult caller = interpreted(topArtifact, List.of(top.callerMethod()))
                    .get(top.callerMethod());
            final Analyzer topAnalyzer = analyzerOf(topArtifact);
            final CallSite topCall = caller == null ? null
                    : caller.calls().stream().filter(c -> c.index == top.index()).findFirst().orElse(null);
            if (topAnalyzer == null || topCall == null) {
                return null;
            }
            List<Object[]> bounds;
            synchronized (topAnalyzer) {
                bounds = topAnalyzer.combinations(topCall.args, params);
            }
            if (bounds == null) {
                return null;
            }
            return evaluate(bounds, below, artifact, method, index, arg);
        }
    }

    private Callers.Evaluated evaluate(List<Object[]> bounds, List<Callers.Link> below, String artifact, String method,
            int index, int arg) {
        for (int k = 0;; k++) {
            final boolean last = k == below.size();
            final String in = last ? method : below.get(k).via().callerMethod();
            final String inArtifact = last ? artifact : pathOf(below.get(k).via());
            final int at = last ? index : below.get(k).via().index();
            if (inArtifact == null || at < 0) {
                return null;
            }
            if (!interpreted(inArtifact, List.of(in)).containsKey(in)) {
                return null;
            }
            final Analyzer analyzer = analyzerOf(inArtifact);
            if (analyzer == null) {
                return null;
            }
            final Set<List<Object>> next = new LinkedHashSet<>();
            final Set<Object> consts = new LinkedHashSet<>();
            boolean open = false;
            boolean reached = false;
            for (Object[] bound : bounds) {
                final List<CallSite> calls;
                synchronized (analyzer) {
                    calls = analyzer.specializedCalls(in, bound, last ? null : below.get(k).storedIn());
                }
                if (calls == null) {
                    return null;
                }
                final CallSite cs = calls.stream().filter(c -> c.index == at).findFirst().orElse(null);
                if (cs == null) {
                    // not reached with these constants
                    continue;
                }
                if (last) {
                    final AVal v = cs.args[arg];
                    reached = true;
                    consts.addAll(v.consts());
                    open |= v.completeness() != AVal.Completeness.EXACT || v.params() != 0 || !v.stored().isEmpty();
                } else {
                    final List<Object[]> c;
                    synchronized (analyzer) {
                        c = analyzer.combinations(cs.args, below.get(k).params());
                    }
                    if (c == null) {
                        return null;
                    }
                    c.forEach(b -> next.add(Arrays.asList(b)));
                    if (next.size() > Analyzer.MAX_COMBINATIONS) {
                        return null;
                    }
                }
            }
            if (last) {
                // not evaluated to constants: what the analysis found stands
                return reached && consts.isEmpty() && open ? null : new Callers.Evaluated(consts, open);
            }
            bounds = next.stream().map(List::toArray).toList();
        }
    }

    /** The path of a site's artifact, or {@code null} if it isn't analyzed. */
    private String pathOf(Callers.Site site) {
        final Program.Artifact a = site.artifact() == null ? null : program.artifact(site.artifact().path());
        return a == null ? null : a.path();
    }

    @Override
    public List<Callers.Hit> resolveOnReceiver(String method, AVal.StoredParam stored) {
        return Callers.resolveOnReceiver(program.calls(), this::callsTo, this, method, stored);
    }

    /**
     * Returns the calls that may run a method: those to it and, through a supertype, to the same
     * method declared there, interfaces included, in any analyzed artifact, each with its caller's
     * interpretation in that artifact.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @return the calls, by the method they invoke as {@link Calls#named} orders them,
     *         then in {@link Callers.Call#ORDER}
     */
    @Override
    public List<Callers.Call> callsReaching(String method) {
        return Callers.reaching(program.calls(), this::callsTo, method);
    }

    @Override
    public String declared(String named) {
        return program.calls().declared(named);
    }

    /**
     * The class table as an artifact sees it.
     *
     * @param artifact the artifact's path
     * @return its view
     */
    @Override
    public Hierarchy.View view(String artifact) {
        return program.artifact(artifact).view();
    }

    /** The calls reaching a method, by its declaring key, with their callers' analyses; computed once. */
    private List<Callers.Call> callsTo(String source) {
        return once(calls, openCalls, source, this::findCalls);
    }

    private List<Callers.Call> findCalls(String source) {
        final List<Callers.Call> found = new ArrayList<>();
        callerKeysByArtifact(source).forEach((artifact, callers) -> {
            final Program.Artifact src = program.artifact(artifact);
            final Map<String, Analyzer.MethodResult> results = interpreted(artifact, callers);
            final Analyzer analyzer = analyzerOf(artifact);
            if (analyzer == null) {
                return;
            }
            final ObjectCalls objects = objectsFor(artifact, results);
            for (String key : callers) {
                final Analyzer.MethodResult m = results.get(key);
                if (m == null) {
                    continue;
                }
                for (CallSite cs : m.calls()) {
                    if (analyzedClasses.contains(cs.owner)
                            && program.calls().declared(cs.owner + "." + cs.name + cs.descriptor).equals(source)) {
                        found.add(new Callers.Call(analyzer, objects, m, cs, src == null ? null : src.coordinates(),
                                artifact.isEmpty() ? "" : artifact + "/"));
                    }
                }
            }
        });
        found.sort(Callers.Call.ORDER);
        return List.copyOf(found);
    }

    /**
     * What a question of the index's own gives, found once for all asking it; if it needs a method
     * not interpreted yet, once until the next round, and whoever asks has no answer yet either.
     */
    private <T> T once(Map<String, T> answers, Map<String, T> partial, String key, Function<String, T> find) {
        final T known = answers.get(key);
        if (known != null) {
            return known;
        }
        final boolean[] asking = open.get();
        final T soFar = partial.get(key);
        if (soFar != null) {
            asking[0] = true;
            return soFar;
        }
        // whether this one is open, not what the thread asked before it
        final boolean before = asking[0];
        asking[0] = false;
        final T found;
        final boolean incomplete;
        try {
            found = find.apply(key);
        } finally {
            incomplete = asking[0];
            asking[0] |= before;
        }
        final T raced = (incomplete ? partial : answers).putIfAbsent(key, found);
        return raced == null ? found : raced;
    }

    /** The methods calling every copy of a method, by the artifacts containing their class, in the class table's order. */
    private Map<String, List<String>> callerKeysByArtifact(String source) {
        final Set<String> callerKeys = new TreeSet<>();
        for (int id : graph.methods(source)) {
            for (int caller : graph.callers(id)) {
                callerKeys.add(graph.methodKey(caller));
            }
        }
        final Map<String, List<String>> byArtifact = new TreeMap<>(hierarchy::compare);
        for (String key : callerKeys) {
            for (String artifact : hierarchy.artifacts(key.substring(0, key.indexOf('.')))) {
                byArtifact.computeIfAbsent(artifact, k -> new ArrayList<>()).add(key);
            }
        }
        return byArtifact;
    }

    /**
     * The number of methods interpreted so far, for logging.
     *
     * @return the methods, counted once per artifact interpreting them
     */
    public long methodsInterpreted() {
        return workers.interpretations();
    }

    /**
     * The number of times a value came down to a call another way than its {@link Callers.Route}
     * says, for logging: what happens to an object made with it there isn't followed.
     *
     * @return the other ways, over all questions
     */
    public long otherWays() {
        return otherWays.sum();
    }

    /**
     * The number of distinct artifacts interpreted in, for logging.
     *
     * @return the artifacts
     */
    public int artifactsInterpreted() {
        return interpreted.size();
    }

    /**
     * The time spent reading artifacts and interpreting methods so far, for logging.
     *
     * @return milliseconds, summed over threads
     */
    public long millis() {
        return nanos.get() / 1_000_000 + workers.millis();
    }

    /** The call sites reaching a method, by its declaring key; computed once. */
    private List<Callers.Site> sitesOf(String source) {
        return once(sites, openSites, source, this::findSites);
    }

    /** The call sites reaching a method, by its declaring key: those of the calls reaching it. */
    private List<Callers.Site> findSites(String source) {
        final List<Callers.Site> result = new ArrayList<>();
        for (Callers.Call c : callsTo(source)) {
            final Callers.Site site = Callers.site(c.caller(), c.call(), c.artifact(), c.prefix(), c.objects());
            if (site != null) {
                result.add(site);
            }
        }
        result.sort(Callers.SITE_ORDER);
        return List.copyOf(result);
    }

    /**
     * The interpretations kept of an artifact's methods, final, and the same whatever was asked
     * before. Methods needed that aren't among them are noted for the next round, and the question
     * a thread is asking has no answer yet.
     */
    private Map<String, Analyzer.MethodResult> interpreted(String artifact, Collection<String> methods) {
        final Map<String, Analyzer.MethodResult> done = interpreted.computeIfAbsent(artifact, k -> new ConcurrentHashMap<>());
        if (program.artifact(artifact) == null) {
            return done;
        }
        for (String m : methods) {
            if (!done.containsKey(m)) {
                missing.computeIfAbsent(artifact, k -> ConcurrentHashMap.newKeySet()).add(m);
                open.get()[0] = true;
            }
        }
        return done;
    }

    @Override
    public <T> Optional<T> ask(Supplier<T> question) {
        final boolean[] asking = open.get();
        final boolean before = asking[0];
        asking[0] = false;
        try {
            final T answer = question.get();
            return asking[0] ? Optional.empty() : Optional.of(answer);
        } catch (RuntimeException e) {
            // from what isn't there yet; if not, it's thrown again when nothing is missing
            if (asking[0]) {
                return Optional.empty();
            }
            throw e;
        } finally {
            asking[0] = before;
        }
    }

    @Override
    public boolean open() {
        return open.get()[0];
    }

    /**
     * Interprets the methods questions asked since the last round needed and that weren't
     * interpreted, with what they depend on in any artifact, until nothing is left to interpret. No
     * question may be asked meanwhile.
     *
     * @param parallel the threads to interpret with
     * @return {@code false} if there were none: no question asked since the last round is open
     * @throws IOException if interpreting an artifact fails: then no question left open can be answered
     */
    public boolean round(Parallel parallel) throws IOException {
        if (!fieldsAsked.getAndSet(false) && missing.isEmpty()) {
            return false;
        }
        final Map<String, List<String>> asked = new TreeMap<>();
        missing.forEach((artifact, methods) -> asked.put(artifact, methods.stream().sorted().toList()));
        missing.clear();
        openCalls.clear();
        openSites.clear();
        final List<String> artifacts = List.copyOf(asked.keySet());
        parallel.apply(artifacts, a -> {
            final Workers.Site site = site(a);
            workers.post(site, () -> site.analyzer.ask(asked.get(a)));
            return null;
        });
        do {
            parallel.apply(Collections.nCopies(parallel.threads(), workers), w -> {
                w.work();
                return null;
            });
            fillHeap();
        } while (tellApart());
        parallel.apply(artifacts, a -> {
            keep(a, asked.get(a));
            return null;
        });
        rounds++;
        return true;
    }

    /** Keeps the interpretations of methods a round was for. */
    private void keep(String artifact, List<String> methods) {
        final Map<String, Analyzer.MethodResult> done = interpreted.get(artifact);
        final Analyzer analyzer = site(artifact).analyzer;
        synchronized (analyzer) {
            // a method the JAR doesn't have, e.g. of a copy the class table didn't keep, has no result
            for (String m : methods) {
                final Analyzer.MethodResult r = analyzer.result(m);
                done.putIfAbsent(m, r == null ? EMPTY : r);
            }
            // and the closure's, final too: what's kept doesn't depend on what other rounds
            // interpret, e.g. the calls setting up objects (ObjectCalls)
            for (String m : analyzer.closure(methods)) {
                final Analyzer.MethodResult r = analyzer.result(m);
                if (r != null) {
                    done.putIfAbsent(m, r);
                }
            }
        }
    }

    /**
     * The rounds of interpreting so far, for logging.
     *
     * @return the rounds
     */
    public int rounds() {
        return rounds;
    }

    /** An artifact's site: its classes, read once, interpreted by {@link #workers}; {@code null} if it isn't analyzed. */
    private Workers.Site site(String artifact) {
        final Program.Artifact src = program.artifact(artifact);
        if (src == null) {
            return null;
        }
        return analyses.computeIfAbsent(artifact, k -> {
            final long t0 = System.nanoTime();
            final Analyzer a = new Analyzer(program.models(src.jar()));
            a.siteIds(siteIds.of(artifact));
            a.recordOrderOf(orderOf.apply(src));
            a.externalReturns(new SiteReturns(artifact));
            a.analyzedClasses(analyzedClasses);
            a.keepLatest();
            a.onExported(method -> publish(artifact, a, method));
            a.onExportedField(field -> publishField(artifact, a, field));
            nanos.addAndGet(System.nanoTime() - t0);
            return new Workers.Site(a);
        });
    }

    /** Returns the analyzer of an already-loaded artifact site, or {@code null}. */
    private Analyzer analyzerOf(String artifact) {
        final Workers.Site s = analyses.get(artifact);
        return s == null ? null : s.analyzer;
    }

    /**
     * Returns a shared {@link ObjectCalls} over an artifact's interpreted methods, rebuilding it
     * only when additional methods have been interpreted since the last snapshot.
     *
     * @param artifact the artifact's path
     * @param results the artifact's interpreted methods so far
     * @return the shared {@link ObjectCalls}
     */
    private ObjectCalls objectsFor(String artifact, Map<String, Analyzer.MethodResult> results) {
        final int size = results.size();
        final CachedObjects cached = objectCalls.get(artifact);
        if (cached != null && cached.size() == size) {
            return cached.calls();
        }
        final List<Analyzer.MethodResult> snapshot = List.copyOf(results.values());
        final ObjectCalls built = new ObjectCalls(snapshot, this, program.artifact(artifact).coordinates(), artifact + "/");
        objectCalls.put(artifact, new CachedObjects(snapshot.size(), built));
        return built;
    }

    @Override
    public ObjectCalls callsAt(String artifact, Predicate<String> has, int site) {
        final String in = siteIds.artifactOf(site);
        // asked for even if interpreted already, for what it returned: only what's asked for is kept
        final String method = siteIds.methodOf(site);
        return in.equals(artifact) && has.test(method) ? null : objectsFor(in, interpreted(in, List.of(method)));
    }

    @Override
    public List<AVal.Ref> rows(String artifact, AVal.PendingKey key) {
        return analyzer(artifact).rows(key);
    }

    /** An {@link ObjectCalls} snapshot paired with the number of methods it was built over. */
    private record CachedObjects(int size, ObjectCalls calls) {
    }

    /**
     * The number of methods of other artifacts summarized for their callers, for logging.
     *
     * @return the methods
     */
    public long methodsSummarized() {
        return summarized.get();
    }

    /**
     * The number of methods stopped at the interpretation cap, for logging.
     *
     * @return artifact path -> its capped methods, for the artifacts with any
     */
    public Map<String, Integer> cappedMethods() {
        final Map<String, Integer> result = new TreeMap<>();
        analyses.forEach((artifact, site) -> {
            synchronized (site.analyzer) {
                if (site.analyzer.cappedMethods() > 0) {
                    result.put(artifact, site.analyzer.cappedMethods());
                }
            }
        });
        return result;
    }

    /** A method of an artifact, {@code owner.name+descriptor} as referenced. */
    private record Node(String artifact, String method) {
    }

    /** A published value of a method or static field of an artifact, as read from other artifacts. */
    private static final class Published<T> {
        /** Whether it's made, and what it is: {@code null} if nothing is known. */
        private volatile boolean made;
        private volatile T value;
        /** The artifacts whose interpretations read it, to be told when it changes. */
        private final Set<String> subscribers = ConcurrentHashMap.newKeySet();
        /** Whether its artifact has been asked to make it. */
        private final AtomicBoolean requested = new AtomicBoolean();

        /** Returns the published value, or {@code pending} if not made yet. */
        T read(T pending) {
            return made ? value : pending;
        }
    }

    private Published<ExternalReturns.Summary> published(Node n) {
        return published.computeIfAbsent(n, k -> new Published<>());
    }

    /** The published state of a static field of an artifact. */
    private Published<AVal.Passed> publishedField(Node n) {
        return publishedFields.computeIfAbsent(n, k -> new Published<>());
    }

    /** The method of another analyzed artifact a call from an artifact runs exactly, or {@code null}. */
    private Node node(String from, String call) {
        final int dot = call.indexOf('.');
        final String owner = call.substring(0, dot);
        if (!analyzedClasses.contains(owner)) {
            return null;
        }
        final Hierarchy.View view = view(from);
        final String artifact = view.artifactOf(owner);
        if (artifact == null || artifact.equals(from) || program.artifact(artifact) == null) {
            return null;
        }
        return Calls.runsNamed(view, call) ? new Node(artifact, call) : null;
    }

    /**
     * Any declared method (exact or dispatchable) of another analyzed artifact, or {@code null}.
     *
     * @param from the calling artifact
     * @param call {@code owner.name+descriptor}
     * @return the target node in another artifact, or {@code null}
     */
    private Node methodNode(String from, String call) {
        final int dot = call.indexOf('.');
        if (dot < 0) {
            return null;
        }
        final String owner = call.substring(0, dot);
        if (!analyzedClasses.contains(owner)) {
            return null;
        }
        final Hierarchy.View view = view(from);
        final String artifact = view.artifactOf(owner);
        if (artifact == null || artifact.equals(from) || program.artifact(artifact) == null) {
            return null;
        }
        final ClassInfo info = view.get(owner);
        return info != null && info.methods().contains(call.substring(dot + 1)) ? new Node(artifact, call) : null;
    }

    /**
     * Resolves a virtual or interface call on a concrete receiver class to the implementing method
     * in another analyzed artifact, or {@code null}.
     *
     * @param from the calling artifact
     * @param receiverType internal name of the receiver's concrete class
     * @param member {@code name+descriptor}
     * @return the implementing method {@code owner.name+descriptor} in another artifact, or {@code null}
     */
    private String resolveDispatch(String from, String receiverType, String member) {
        final Hierarchy.View view = view(from);
        final String method = Calls.runOn(view, receiverType, member);
        if (method == null) {
            return null;
        }
        final String artifact = view.artifactOf(method.substring(0, method.indexOf('.')));
        return artifact != null && !artifact.equals(from) && program.artifact(artifact) != null ? method : null;
    }

    /** The static field of another analyzed artifact as seen from {@code from}, or {@code null}. */
    private Node fieldNode(String from, String field) {
        final int dot = field.indexOf('.');
        if (dot < 0) {
            return null;
        }
        final String owner = field.substring(0, dot);
        if (!analyzedClasses.contains(owner)) {
            return null;
        }
        final String artifact = view(from).artifactOf(owner);
        if (artifact == null || artifact.equals(from) || program.artifact(artifact) == null) {
            return null;
        }
        return new Node(artifact, field);
    }

    /** Has a method's artifact interpret it, with what it depends on, and publish its summary each time it does. */
    private void request(Node n) {
        if (!published(n).requested.compareAndSet(false, true)) {
            return;
        }
        final Workers.Site site = site(n.artifact());
        workers.post(site, () -> {
            final Analyzer a = site.analyzer;
            if (!a.ask(List.of(n.method())).isEmpty()) {
                // nothing to interpret: what it returns isn't known
                publish(n, null);
            } else if (a.export(n.method())) {
                publish(n.artifact(), a, n.method());
            }
        });
    }

    /** Has a static field's artifact interpret its writers, and publish its value as it settles or grows. */
    private void requestField(Node n) {
        if (!publishedField(n).requested.compareAndSet(false, true)) {
            return;
        }
        final Workers.Site site = site(n.artifact());
        workers.post(site, () -> {
            final Analyzer a = site.analyzer;
            if (a.askField(n.method())) {
                publishField(n, null);
            } else if (a.exportField(n.method())) {
                publishField(n.artifact(), a, n.method());
            }
        });
    }

    /** Publishes a static field's value as its artifact left it, holding the analyzer's monitor. */
    private void publishField(String artifact, Analyzer a, String field) {
        publishField(new Node(artifact, field), a.fieldSummary(field));
    }

    /**
     * Publishes a static field's value if it changed, telling the artifacts reading it.
     */
    private void publishField(Node n, AVal.Passed value) {
        final Published<AVal.Passed> p = publishedField(n);
        if (p.made && Objects.equals(p.value, value)) {
            return;
        }
        p.value = value;
        p.made = true;
        final List<String> field = List.of(n.method());
        for (String reader : p.subscribers) {
            final Workers.Site site = analyses.get(reader);
            workers.post(site, () -> site.analyzer.externalFieldsChanged(field));
        }
    }

    /** Publishes a method's summary as its artifact's interpretation left it, holding the analyzer's monitor. */
    private void publish(String artifact, Analyzer a, String method) {
        publish(new Node(artifact, method), a.exportedSummary(method));
    }

    /**
     * Publishes a summary if it changed, telling the artifacts reading it.
     */
    private void publish(Node n, ExternalReturns.Summary summary) {
        final Published<ExternalReturns.Summary> p = published(n);
        if (p.made && Objects.equals(p.value, summary)) {
            return;
        }
        p.value = summary;
        if (!p.made) {
            p.made = true;
            if (summary != null) {
                summarized.incrementAndGet();
            }
        }
        final List<String> call = List.of(n.method());
        for (String reader : p.subscribers) {
            final Workers.Site site = analyses.get(reader);
            workers.post(site, () -> site.analyzer.externalChanged(call));
        }
    }

    /**
     * What methods of other artifacts return, as an artifact reads them: it's told of a summary's
     * changes by a message to its site.
     */
    private final class SiteReturns implements ExternalReturns {
        private final String artifact;

        SiteReturns(String artifact) {
            this.artifact = artifact;
        }

        @Override
        public String inheritedTarget(String named, boolean special) {
            final int dot = named.lastIndexOf('.', named.indexOf('('));
            if (named.charAt(dot + 1) == '<') {
                return null;
            }
            final String method = resolveDispatch(artifact, named.substring(0, dot), named.substring(dot + 1));
            return method != null && (special || Calls.runsNamed(view(artifact), method)) ? method : null;
        }

        @Override
        public String dispatchTarget(String receiverType, String member) {
            return resolveDispatch(artifact, receiverType, member);
        }

        @Override
        public AVal held(String method, String field, Collection<Integer> objects, AVal value) {
            if (!runs.test(artifact, method)) {
                return value;
            }
            if (value.mayDifferByObject()) {
                worthTellingApart.add(field);
            }
            final Boolean all = toldApart.get(field);
            return all == null ? AVal.PENDING : all ? heap.held(objects, field, value) : value;
        }

        @Override
        public AVal heldOnceKnown(String method, String field, Collection<Integer> objects, AVal value) {
            if (!value.mayDifferByObject() || !runs.test(artifact, method)) {
                return value;
            }
            if (!decided.contains(field)) {
                worthTellingApart.add(field);
                readApart.add(field);
                fieldsAsked.set(true);
                open.get()[0] = true;
                return value;
            }
            return toldApart.get(field) ? heap.held(objects, field, value) : value;
        }

        @Override
        public void requestHeld(String field) {
            readApart.add(field);
        }

        @Override
        public AVal.Passed evaluated(String call, Object[] bound) {
            final Node n = methodNode(artifact, call);
            final Published<ExternalReturns.Summary> p = n == null ? null : published.get(n);
            // not asked for: a call evaluated is one the method's own interpretation read, which did;
            // the specialized results the analyzer keeps aren't invalidated after
            if (p == null || !p.made || p.value == null) {
                return null;
            }
            final Analyzer analyzer = analyzerOf(n.artifact());
            if (analyzer == null) {
                return null;
            }
            synchronized (analyzer) {
                return analyzer.specializedReturn(n.method(), bound);
            }
        }

        @Override
        public AVal.Passed returnedGiven(String target, GivenObjects classes) {
            final Node n = methodNode(artifact, target);
            final Analyzer analyzer = n == null ? null : analyzerOf(n.artifact());
            return analyzer == null ? null : analyzer.returnGiven(n.method(), classes);
        }

        @Override
        public void need(String method) {
            final Node n = methodNode(artifact, method);
            if (n == null) {
                interpreted(artifact, List.of(method));
                return;
            }
            if (!published(n).made) {
                // published by the round, also if the method was interpreted without being asked for from elsewhere
                DemandCallIndex.this.request(n);
                missing.computeIfAbsent(n.artifact(), k -> ConcurrentHashMap.newKeySet()).add(n.method());
                open.get()[0] = true;
            }
        }

        @Override
        public boolean open() {
            return DemandCallIndex.this.open();
        }

        @Override
        public boolean inOtherArtifact(String internalName) {
            if (!analyzedClasses.contains(internalName)) {
                return false;
            }
            final String owner = view(artifact).artifactOf(internalName);
            return owner != null && !owner.equals(artifact);
        }

        @Override
        public ExternalReturns.Summary returned(String call) {
            final Node n = node(artifact, call);
            return n == null ? null : readMethod(n);
        }

        @Override
        public ExternalReturns.Summary dispatched(String target) {
            final Node n = methodNode(artifact, target);
            return n == null ? null : readMethod(n);
        }

        /** Has this site told of changes to {@code n}'s summary, and returns it as it is. */
        private ExternalReturns.Summary readMethod(Node n) {
            final Published<ExternalReturns.Summary> p = published(n);
            // before reading it: told of a change made after the read
            p.subscribers.add(artifact);
            return p.read(PENDING_SUMMARY);
        }

        @Override
        public void request(String method) {
            final Node n = methodNode(artifact, method);
            if (n != null) {
                DemandCallIndex.this.request(n);
            }
        }

        @Override
        public AVal.Passed field(String field) {
            final Node n = fieldNode(artifact, field);
            if (n == null) {
                return null;
            }
            final Published<AVal.Passed> p = publishedField(n);
            p.subscribers.add(artifact);
            return p.read(PENDING);
        }

        @Override
        public void requestField(String field) {
            final Node n = fieldNode(artifact, field);
            if (n != null) {
                DemandCallIndex.this.requestField(n);
            }
        }
    }

    private static final Analyzer.MethodResult EMPTY = new Analyzer.MethodResult("", "", "", List.of(), AVal.UNKNOWN);
}
