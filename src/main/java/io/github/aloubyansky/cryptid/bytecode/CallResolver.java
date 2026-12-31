package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Predicate;
import java.util.function.Supplier;

import io.github.aloubyansky.cryptid.program.CalledMethod;
import io.github.aloubyansky.cryptid.program.Hierarchy;

/** Resolves the values of a method's parameters from its callers, possibly in other artifacts. */
public interface CallResolver {

    /**
     * Asks a question, any use of this resolver.
     *
     * @param <T> the answer
     * @param question gives the answer, not {@code null}; called by this thread
     * @return the answer, or empty if it needs methods that aren't interpreted yet: to be asked again
     *         once they are
     */
    default <T> Optional<T> ask(Supplier<T> question) {
        return Optional.of(question.get());
    }

    /**
     * Whether the question this thread is asking has needed a method that isn't interpreted yet:
     * what was found for it since may lack something, and isn't to be kept.
     *
     * @return {@code true} if it has no answer yet
     */
    default boolean open() {
        return false;
    }

    /**
     * Resolves the values of a method's parameters from its callers: the constants they pass,
     * and, where a caller passes on its own parameter or a field stored from one, those its
     * callers pass, as far up as values are passed on.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @param params the parameters to resolve, one bit per parameter index
     * @return the constants passed by callers, each with the call site passing it, in a stable
     *         order; empty if none
     */
    default List<Callers.Hit> resolve(String method, long params) {
        return resolve(method, params, null, null);
    }

    /**
     * Resolves the values of a method's parameters from its callers, as {@link #resolve(String,
     * long)}, collecting why the answer may be incomplete.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @param params the parameters to resolve, one bit per parameter index
     * @param gaps receives each gap found, located; {@code null} not to collect them
     * @return the constants passed by callers, each with the call site passing it
     */
    default List<Callers.Hit> resolve(String method, long params, Flow.Gaps gaps) {
        return resolve(method, params, null, gaps);
    }

    /**
     * Resolves the values of a method's parameters, as {@link #resolve(String, long, Flow.Gaps)},
     * from the calls that may be on objects of a class.
     *
     * @param method the method, {@code owner.name+descriptor}, storing the parameters into a field
     *        of its object
     * @param params the parameters to resolve, one bit per parameter index
     * @param on the class of the object, internal name, {@code null} for any
     * @param gaps receives each gap found, located; {@code null} not to collect them
     * @return the constants passed by callers, each with the call site passing it
     */
    List<Callers.Hit> resolve(String method, long params, String on, Flow.Gaps gaps);

    /**
     * Resolves a value kept in a field, from all callers of the method that stored it, e.g. a
     * constructor, on objects of the class it was read on, if known. The values have no {@link Callers.Hit#route}: the calls
     * down to the storing method
     * aren't on the way to the call reading the field, as that method has returned. With them as the
     * route, what's made with the value would be followed back into the constructor, and lost.
     *
     * @param stored the field's stored parameter
     * @return the constants passed by callers, each with the call site passing it
     */
    default List<Callers.Hit> resolveStored(AVal.StoredParam stored) {
        final List<Callers.Hit> hits = resolve(stored.method(), 1L << stored.index(), stored.readOn(), null);
        final List<Callers.Hit> result = new ArrayList<>(hits.size());
        for (Callers.Hit h : hits) {
            result.add(h.route() == null ? h : new Callers.Hit(h.value(), h.site(), null, h.servedClass(), h.open(), h.row()));
        }
        return result;
    }

    /**
     * Resolves where constants selected by a method's parameters are chosen: up its callers as far
     * as the arguments passed for those parameters depend on the callers' own parameters, each
     * caller passing constants given those the call evaluates to with them, where the resolver can
     * evaluate them (see {@link Evaluation}).
     *
     * @param method the method, {@code owner.name+descriptor}
     * @param selectors the parameters selecting the constants, one bit per parameter index
     * @param consts the constants; none for a value only callers can tell, e.g. a name put together from
     *        what they pass
     * @param open whether the value may also be other than the constants
     * @param call the call whose argument it is, in {@code method}
     * @param arg the argument's index
     * @param artifact the artifact of {@code method}, by path
     * @return where they're chosen
     */
    Callers.Selected select(String method, long selectors, Set<Object> consts, boolean open, CallSite call, int arg,
            String artifact);

    /**
     * The value of an argument of a call for the objects the callers of its method give, where
     * their classes decide it, e.g. a getter of a parameter that's overridden.
     *
     * @param call the call
     * @param arg the argument's index
     * @return the value; as the call's method alone has it if callers tell no more
     */
    default AVal given(CallSite call, int arg) {
        return call.args()[arg];
    }

    /**
     * Resolves a field read on the receiver of a method, {@code this.f}, from its callers: through
     * the objects each call's receiver is, in the caller's analysis, as far up as receivers are
     * passed on. A method nothing calls gives nothing. If the calls' objects give no value, e.g.
     * they come from a lookup no caller resolves, every call storing the field gives its value.
     *
     * @param method the method reading the field, {@code owner.name+descriptor}
     * @param stored the field's stored parameter, tagged with the receiver only
     * @return the constants chosen for the callers' objects, each with the call site choosing it
     */
    default List<Callers.Hit> resolveOnReceiver(String method, AVal.StoredParam stored) {
        return resolveStored(stored);
    }

    /**
     * Returns the calls that may run a method, through supertypes too, in any analyzed artifact,
     * each with its caller's interpretation there: for following objects a method returns to
     * callers in other artifacts.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @return the calls, in a stable order; empty where the resolver doesn't know calls, which
     *         keeps objects within their artifact
     */
    default List<Callers.Call> callsReaching(String method) {
        return List.of();
    }

    /**
     * The method a call names, as the class declaring it has it.
     *
     * @param named the method as a call names it, {@code owner.name+descriptor}
     * @return the method declared, or {@code named} itself if no analyzed class declares it or the
     *         resolver has no class table
     */
    default String declared(String named) {
        return named;
    }

    /**
     * The class table as an artifact sees it, for matching the calls of its methods.
     *
     * @param artifact the artifact's path, e.g. {@code g/a/v}
     * @return its view
     */
    default Hierarchy.View view(String artifact) {
        throw new UnsupportedOperationException("no class table");
    }

    /**
     * Finds the methods of an artifact with a call, or a method reference, that each of several
     * tests accepts, from the instructions alone.
     *
     * @param <K> the tests' keys
     * @param artifact the artifact's path
     * @param tests tests of a call, by key
     * @return the methods each test accepts a call of, {@code owner.name+descriptor}, by the
     *         test's key; a test accepting none has no entry
     */
    default <K> Map<K, Set<String>> methodsCalling(String artifact, Map<K, Predicate<CalledMethod>> tests) {
        throw new UnsupportedOperationException("no code");
    }

    /**
     * Interprets methods of an artifact with the methods their values depend on there ({@link
     * Analyzer#closure}), and what methods and static fields of other artifacts give them, until
     * all of it is final.
     *
     * @param artifact the artifact's path
     * @param methods the methods, {@code owner.name+descriptor}
     * @return the methods and those they depend on, interpreted
     */
    default Closure closure(String artifact, Set<String> methods) {
        throw new UnsupportedOperationException("no code");
    }

    /**
     * Methods of an artifact interpreted with those their values depend on there. The counts are of
     * these methods only, whatever else was interpreted in the artifact for other questions.
     *
     * @param methods the interpreted methods, in the order of the artifact's classes
     * @param failedMethods the number of them whose bytecode couldn't be interpreted
     * @param unknownOriginReads the field reads in them on objects of unknown origin, which give nothing
     */
    record Closure(List<Analyzer.MethodResult> methods, int failedMethods, int unknownOriginReads) {
    }

    /**
     * The calls of the artifact a site is in, if the asking one doesn't have them: an object's
     * constructor is called where it's created, e.g. in a caller of the methods asking.
     *
     * @param artifact the asking artifact's path
     * @param has whether the asking one has the calls of a method of that artifact
     * @param site the site, of an object's creation or of a call
     * @return the calls among that artifact's methods, or {@code null} if the asking one has the site's
     */
    default ObjectCalls callsAt(String artifact, Predicate<String> has, int site) {
        return null;
    }

    /**
     * What an object of the program is given for the fields a method stores a parameter into.
     *
     * @param stored the parameter
     * @param object the site creating the object
     * @return what's given, by who gives it; none, and that there may be more, if the resolver doesn't
     *         have the program's objects
     */
    default Given givenTo(AVal.StoredParam stored, int object) {
        return new Given(Map.of(), true);
    }

    /**
     * What an object is given.
     *
     * @param values the values, by who gives them, in a stable order
     * @param more whether it may be given others, by code that isn't known to be on it
     */
    record Given(Map<ProgramHeap.Giver, AVal> values, boolean more) {
    }

    /**
     * What a lookup by a method's parameters may return where no call says what they are.
     *
     * @param artifact the path of the artifact the method is in
     * @param key the lookup's pending key, of that artifact's analysis
     * @return the objects the map holds, ascending; empty if none are known
     */
    default List<AVal.Ref> rows(String artifact, AVal.PendingKey key) {
        return List.of();
    }
}
