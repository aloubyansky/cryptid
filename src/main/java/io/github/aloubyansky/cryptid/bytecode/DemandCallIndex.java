package io.github.aloubyansky.cryptid.bytecode;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.BiPredicate;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.function.Supplier;

import io.github.aloubyansky.cryptid.program.CalledMethod;
import io.github.aloubyansky.cryptid.program.Calls;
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
 * It puts the parts together: {@link Rounds} interprets, {@link Facts} is what's known then, {@link
 * Callers}, {@link GivenValues} and {@link Evaluation} follow values over it.
 *
 * <p>
 * Thread-safe, for questions asked by several threads. Interpretations, and the classes of the
 * artifacts interpreted in, are kept for the life of the index.
 */
public final class DemandCallIndex implements CallResolver {

    private final Program program;
    private final KeptResults kept;
    private final ArtifactAnalyses analyses;
    private final Facts facts;
    private final Rounds rounds;
    private final ProgramHeap heap = new ProgramHeap();
    private final StoresAtCalls stores;
    /** What callers' objects decide. */
    private final GivenValues givenValues;
    /** declaring method key -> the call sites reaching it, in {@link Site#ORDER} */
    private final KeptResults.Answers<List<Site>> sites;
    private final LongAdder otherWays = new LongAdder();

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
        final SiteIds siteIds = new SiteIds();
        this.kept = new KeptResults(program);
        this.stores = new StoresAtCalls(heap, program.calls(), program.graph(), this::fieldWriters,
                m -> runs.test(m.artifact(), m.name()));
        final FieldsApart fields = new FieldsApart(heap, stores, kept, runs);
        this.analyses = new ArtifactAnalyses(program, kept, fields, siteIds, orderOf);
        this.rounds = new Rounds(analyses, kept, fields, stores);
        this.facts = new Facts(program, analyses, kept, fields, stores, siteIds);
        this.givenValues = new GivenValues(facts, program.calls(), program.classNames());
        this.sites = kept.answers(this::findSites);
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
    public <T> Optional<T> ask(Supplier<T> question) {
        return kept.ask(question);
    }

    @Override
    public boolean open() {
        return kept.open();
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
        return rounds.next(parallel);
    }

    @Override
    public <K> Map<K, Set<String>> methodsCalling(String artifact, Map<K, Predicate<CalledMethod>> tests) {
        return facts.methodsCalling(artifact, tests);
    }

    @Override
    public MethodResult.Closure closure(String artifact, Set<String> methods) {
        return facts.closure(artifact, methods);
    }

    @Override
    public List<Hit> resolve(String method, long params, String on, Gaps gaps) {
        return Callers.resolve(program.calls(), sites::of, method, params, on, gaps, otherWays, this::computed);
    }

    @Override
    public Selected select(String method, long selectors, Set<Object> consts, boolean open, CallSite call, int arg,
            String artifact) {
        if (call.index < 0) {
            return Callers.select(program.calls(), sites::of, method, selectors, consts, open);
        }
        return Callers.select(program.calls(), sites::of, method, selectors, consts, open,
                new Evaluation(facts, artifact, call, arg), null);
    }

    /** What an argument is that a caller computes from what it's given itself. */
    private Selected computed(Site site, int arg, Route down) {
        final String artifact = facts.pathOf(site);
        return artifact == null || site.index() < 0 || down == null ? null
                : Callers.select(program.calls(), sites::of, site.callerMethod(), site.args()[arg].value().selectors(),
                        Set.of(), true, new Evaluation(facts, artifact, site.call(), arg), down);
    }

    @Override
    public AVal given(CallSite call, int arg) {
        final String artifact = facts.artifactOf(call);
        return artifact == null ? call.args()[arg] : facts.oneAtATime(() -> givenValues.value(artifact, call, arg));
    }

    @Override
    public List<Hit> resolveOnReceiver(String method, AVal.StoredParam stored, Gaps gaps) {
        return Callers.resolveOnReceiver(program.calls(), this, method, stored, gaps);
    }

    @Override
    public Set<AVal.StoredParam> inCaller(AVal.StoredParam stored, Call call) {
        return facts.inCaller(stored, call);
    }

    @Override
    public ObjectSetup givenTo(AVal.StoredParam stored, int object) {
        return facts.givenTo(stored, object);
    }

    @Override
    public Call callAt(int site) {
        return facts.callAt(site);
    }

    @Override
    public List<AVal.Ref> rows(String artifact, AVal.PendingKey key) {
        return facts.rows(artifact, key);
    }

    /**
     * Returns the calls that may run a method: those to it and, through a supertype, to the same
     * method declared there, interfaces included, in any analyzed artifact, each with its caller's
     * interpretation in that artifact.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @return the calls, by the method they invoke as {@link Calls#named} orders them,
     *         then in {@link Call#ORDER}
     */
    @Override
    public List<Call> callsReaching(String method) {
        return facts.callsReaching(method);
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

    /** The call sites reaching a method, by its declaring key: those of the calls reaching it. */
    private List<Site> findSites(String source) {
        final List<Site> result = new ArrayList<>();
        for (Call c : facts.callsTo(source)) {
            final Site site = Callers.site(c, new ObjectCalls(this, c.path()));
            if (site != null) {
                result.add(site);
            }
        }
        result.sort(Site.ORDER);
        return List.copyOf(result);
    }

    /** What the parts know, for tests. */
    Facts facts() {
        return facts;
    }

    /** What the program's objects hold, as of the last round. */
    ProgramHeap heap() {
        return heap;
    }

    /** What applies the stores, which says what the heap may lack. */
    StoresAtCalls storesAtCalls() {
        return stores;
    }

    /**
     * The number of methods interpreted so far, for logging.
     *
     * @return the methods, counted once per artifact interpreting them
     */
    public long methodsInterpreted() {
        return analyses.interpretations();
    }

    /**
     * The number of times a value came down to a call another way than its {@link Route}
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
        return kept.artifacts();
    }

    /**
     * The time spent reading artifacts and interpreting methods so far, for logging.
     *
     * @return milliseconds, summed over threads
     */
    public long millis() {
        return analyses.millis();
    }

    /**
     * The rounds of interpreting so far, for logging.
     *
     * @return the rounds
     */
    public int rounds() {
        return rounds.count();
    }

    /**
     * The number of methods of other artifacts summarized for their callers, for logging.
     *
     * @return the methods
     */
    public long methodsSummarized() {
        return analyses.summarized();
    }

    /**
     * The number of methods stopped at the interpretation cap, for logging.
     *
     * @return artifact path -> its capped methods, for the artifacts with any
     */
    public Map<String, Integer> cappedMethods() {
        final Map<String, Integer> result = new TreeMap<>();
        for (String artifact : analyses.artifacts()) {
            final Analyzer analyzer = analyses.of(artifact);
            synchronized (analyzer) {
                if (analyzer.cappedMethods() > 0) {
                    result.put(artifact, analyzer.cappedMethods());
                }
            }
        }
        return result;
    }
}
