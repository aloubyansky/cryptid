package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.BiPredicate;
import java.util.function.Predicate;
import java.util.function.Supplier;

import io.github.aloubyansky.cryptid.program.CalledMethod;
import io.github.aloubyansky.cryptid.program.Calls;
import io.github.aloubyansky.cryptid.program.Hierarchy;
import io.github.aloubyansky.cryptid.program.JarModels;
import io.github.aloubyansky.cryptid.program.Program;

/**
 * Resolves the values of a method's parameters from its callers, finding the callers in the call
 * graph and interpreting them on demand, with what they read, in any artifact.
 *
 * <p>
 * Asking and interpreting take turns. A question ({@link #ask}) is answered from what is
 * interpreted; one needing a method that isn't has no answer yet, and the method is noted. {@link
 * #round} then interprets all methods noted, with what they depend on, and the questions left open
 * are asked again. While questions are asked nothing is interpreted, so what they read is final,
 * and the same whatever else is asked.
 *
 * <p>
 * It puts the parts together: {@link Rounds} has the {@link Analyzer} interpret, {@link Facts} is
 * what's known then, {@link Callers}, {@link GivenValues} and {@link Evaluation} follow values over it.
 *
 * <p>
 * Thread-safe, for questions asked by several threads; interpreting is done by one. Interpretations are
 * kept for the life of the index.
 */
public final class DemandCallIndex implements CallResolver {

    private final Program program;
    private final KeptResults kept;
    private final Analyzer analyzer;
    private final Facts facts;
    private final Rounds rounds;
    private final LimitMeter limits;
    private final ProgramHeap heap;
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
     *        asked by one thread at a time
     * @param runs whether a method may run, by its artifact's path and its key, {@code
     *        owner.name+descriptor}: true for all if that isn't known. What one that doesn't stores
     *        isn't taken for what an object one that does reads holds.
     * @param limits the analysis's limits
     */
    public DemandCallIndex(Program program, Predicate<CallSite> orderOf, BiPredicate<String, String> runs,
            LimitMeter limits) {
        this.program = program;
        this.limits = limits;
        this.heap = new ProgramHeap(limits);
        // in any of the artifacts having a copy of its class
        final Predicate<String> mayRun = m -> {
            for (String artifact : program.classes().artifacts(m.substring(0, m.indexOf('.')))) {
                if (runs.test(artifact, m)) {
                    return true;
                }
            }
            return false;
        };
        final JarModels models = program.models();
        this.kept = new KeptResults(program.classNames());
        this.stores = new StoresAtCalls(heap, program.calls(), program.graph(), models::fieldWriters, mayRun);
        final FieldsApart fields = new FieldsApart(heap, stores, kept, mayRun);
        this.analyzer = new Analyzer(models, fields, limits);
        analyzer.recordOrderOf(orderOf);
        this.rounds = new Rounds(analyzer, kept, fields, stores);
        this.facts = new Facts(program, analyzer, kept, fields, stores);
        this.givenValues = new GivenValues(facts, program.calls(), program.classNames());
        this.sites = kept.answers(this::findSites);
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
     * interpreted, with what they depend on, until nothing is left to interpret. No question may be
     * asked meanwhile.
     *
     * @return {@code false} if there were none: no question asked since the last round is open
     */
    public boolean round() {
        return rounds.next();
    }

    @Override
    public <K> Map<K, Set<String>> methodsCalling(String artifact, Map<K, Predicate<CalledMethod>> tests) {
        return facts.methodsCalling(artifact, tests);
    }

    @Override
    public MethodResult method(String artifact, String method) {
        return facts.method(artifact, method);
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
    public Selected select(String method, long selectors, Set<Object> consts, boolean open, CallSite call, int arg) {
        if (call.index < 0) {
            return Callers.select(program.calls(), sites::of, method, selectors, consts, open);
        }
        return Callers.select(program.calls(), sites::of, method, selectors, consts, open,
                new Evaluation(facts, call, arg), null);
    }

    /** What an argument is that a caller computes from what it's given itself. */
    private Selected computed(Site site, int arg, Route down) {
        return site.index() < 0 || down == null ? null
                : Callers.select(program.calls(), sites::of, site.callerMethod(), site.args()[arg].value().selectors(),
                        Set.of(), true, new Evaluation(facts, site.call(), arg), down);
    }

    @Override
    public LimitMeter limits() {
        return limits;
    }

    @Override
    public AVal given(CallSite call, int arg, Gaps gaps) {
        return givenValues.value(call, arg, gaps);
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
    public List<AVal.Ref> rows(AVal.PendingKey key) {
        return facts.rows(key);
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
            final Site site = Callers.site(c, new ObjectCalls(this));
            if (site != null) {
                result.add(site);
            }
        }
        result.sort(Site.ORDER);
        return List.copyOf(result);
    }

    /** The method a site is in, for tests. */
    String methodOf(int site) {
        return analyzer.methodOf(site);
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
     * @return the methods
     */
    public long methodsInterpreted() {
        return analyzer.interpreted();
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
     * The time spent interpreting methods so far, for logging.
     *
     * @return milliseconds
     */
    public long millis() {
        return rounds.millis();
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
     * The number of methods stopped at the interpretation cap, for logging.
     *
     * @return the methods
     */
    public int cappedMethods() {
        return analyzer.cappedMethods();
    }
}
