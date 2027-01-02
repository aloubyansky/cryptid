package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Predicate;
import java.util.function.Supplier;

import io.github.aloubyansky.cryptid.Limits;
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
     * The analysis's limits.
     *
     * @return the limits, the defaults if not overridden
     */
    default LimitMeter limits() {
        return new LimitMeter(Limits.defaults());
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
    default List<Hit> resolve(String method, long params) {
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
    default List<Hit> resolve(String method, long params, Gaps gaps) {
        return resolve(method, params, null, gaps);
    }

    /**
     * Resolves the values of a method's parameters, as {@link #resolve(String, long, Gaps)},
     * from the calls that may be on objects of a class.
     *
     * @param method the method, {@code owner.name+descriptor}, storing the parameters into a field
     *        of its object
     * @param params the parameters to resolve, one bit per parameter index
     * @param on the class of the object, internal name, {@code null} for any
     * @param gaps receives each gap found, located; {@code null} not to collect them
     * @return the constants passed by callers, each with the call site passing it
     */
    List<Hit> resolve(String method, long params, String on, Gaps gaps);

    /**
     * Resolves a value kept in a field, from all callers of the method that stored it, e.g. a
     * constructor, on objects of the class it was read on, if known. The values have no {@link Hit#chain}: the calls
     * down to the storing method
     * aren't on the way to the call reading the field, as that method has returned. With them as the
     * chain, what's made with the value would be followed back into the constructor, and lost.
     *
     * @param stored the field's stored parameter
     * @param gaps receives the callers' sites passing what isn't known; {@code null} not to collect them.
     *        A storing method nothing calls stores nothing, and {@code null} is no name, so they're none
     * @return the constants passed by callers, each with the call site passing it
     */
    default List<Hit> resolveStored(AVal.StoredParam stored, Gaps gaps) {
        final Gaps found = gaps == null ? null : new Gaps();
        final List<Hit> hits = resolve(stored.method(), 1L << stored.index(), stored.readOn(), found);
        if (found != null) {
            for (Gap g : found.list()) {
                if (g.at() != null && !AVal.onlyNull(g.causes())) {
                    gaps.add(new Gap(g.kind(), g.method(), g.at(), null, g.causes(), g.servedClass()));
                }
            }
        }
        final List<Hit> result = new ArrayList<>(hits.size());
        for (Hit h : hits) {
            result.add(h.chain() == null ? h : new Hit(h.value(), h.site(), null, h.servedClass(), h.open(), h.row()));
        }
        return result;
    }

    /**
     * Resolves where constants selected by a method's parameters are chosen: up its callers as far
     * as the arguments passed for those parameters depend on the callers' own parameters, each
     * caller passing constants given those the call evaluates to with them, where the resolver can
     * evaluate them (see {@link MethodInputResolver}).
     *
     * @param method the method, {@code owner.name+descriptor}
     * @param selectors the parameters selecting the constants, one bit per parameter index
     * @param consts the constants; none for a value only callers can tell, e.g. a name put together from
     *        what they pass
     * @param open whether the value may also be other than the constants
     * @param call the call whose argument it is, in {@code method}
     * @param arg the argument's index
     * @return where they're chosen
     */
    Selected select(String method, long selectors, Set<Object> consts, boolean open, CallSite call, int arg);

    /**
     * What an argument is where a lookup in a map by what a parameter is given decides it, e.g. {@code
     * TABLE.get(uri).name}: for a key a caller chooses, what its row holds, chosen by that caller.
     *
     * @param method the method looking it up, {@code owner.name+descriptor}
     * @param selectors the parameters deciding, one bit per parameter index
     * @param call the call in the method
     * @param arg the argument's index
     * @return the constants, each at a caller's site choosing the key; also at the call where some key isn't known, so that
     *         it may be any row
     */
    default Selected selectRows(String method, long selectors, CallSite call, int arg) {
        return Selected.atCallOnly();
    }

    /**
     * The constants parameters of a method are given where an argument of a call in it is one of them if others say so,
     * e.g. {@code own ? name : "MD5"}: only those given together with what selects them.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @param params the parameters the argument may be, one bit per parameter index
     * @param selectors those selecting it
     * @param call the call in the method
     * @param arg the argument's index
     * @param gaps receives where what's given isn't known
     * @return the constants, each at the site choosing it
     */
    default List<Hit> resolveSelected(String method, long params, long selectors, CallSite call, int arg, Gaps gaps) {
        return resolve(method, params, gaps);
    }

    /**
     * What an argument of a call may be of what fields hold, with what callers give for the parameters selecting it.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @param selectors the parameters selecting it, one bit per parameter index
     * @param call the call in the method
     * @param arg the argument's index
     * @return what it's read from with some caller's input, or {@code null} if that can't be told
     */
    default Set<AVal.StoredParam> storedSelected(String method, long selectors, CallSite call, int arg) {
        return null;
    }

    /**
     * The value of an argument of a call for the objects the callers of its method give, where
     * their classes decide it, e.g. a getter of a parameter that's overridden.
     *
     * @param call the call
     * @param arg the argument's index
     * @param gaps receives the limits that made the value less precise
     * @return the value; as the call's method alone has it if callers tell no more
     */
    default AVal given(CallSite call, int arg, Gaps gaps) {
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
     * @param gaps receives where the objects are given what isn't known
     * @return the constants chosen for the callers' objects, each with the call site choosing it
     */
    default List<Hit> resolveOnReceiver(String method, AVal.StoredParam stored, Gaps gaps) {
        return resolveStored(stored, gaps);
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
    default List<Call> callsReaching(String method) {
        return List.of();
    }

    /**
     * The methods a call may run, in any analyzed artifact, as far as its own method says what it's called on: those of the
     * classes of its receiver or, where these aren't known, of all classes of the type it names, lambdas included.
     *
     * @param call the call
     * @return the methods, in a stable order; the question is open while one isn't interpreted. Empty where the
     *         resolver doesn't know methods, which keeps objects within theirs
     */
    default List<Target> targets(Call call) {
        return List.of();
    }

    /**
     * As {@link #targets}, but only those of the objects the callers of the call's method give it, if they say which.
     *
     * @param call the call
     * @return the methods
     */
    default List<Target> targetsGiven(Call call) {
        return targets(call);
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
     * Methods of an artifact, interpreted, and those of it their values may depend on. Whatever they read, in any
     * artifact, is interpreted with them; the question is open until all of it is final.
     *
     * @param artifact the artifact's path
     * @param methods the methods, {@code owner.name+descriptor}
     * @return the methods and those they depend on, interpreted
     */
    default MethodResult.Closure closure(String artifact, Set<String> methods) {
        throw new UnsupportedOperationException("no code");
    }

    /**
     * A method of an artifact, interpreted.
     *
     * @param artifact the artifact's path
     * @param method the method, {@code owner.name+descriptor}
     * @return its interpretation, or {@code null} if there's none or it isn't interpreted yet: the question asked is open then
     */
    default MethodResult method(String artifact, String method) {
        throw new UnsupportedOperationException("no code");
    }

    /**
     * A call of the program, by its site: e.g. an object's constructor is called where it's created.
     *
     * @param site the site
     * @return the call, or {@code null} if there's none, as for the site creating an object, or it
     *         isn't known
     */
    default Call callAt(int site) {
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
    default ObjectSetup givenTo(AVal.StoredParam stored, int object) {
        return new ObjectSetup(Map.of(), true);
    }

    /**
     * What a lookup by a method's parameters may return where no call says what they are.
     *
     * @param key the lookup's pending key
     * @return the objects the map holds, ascending; empty if none are known
     */
    default List<AVal.Ref> rows(AVal.PendingKey key) {
        return List.of();
    }
}
