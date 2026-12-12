package io.github.aloubyansky.cryptid.bytecode;

import java.util.List;
import java.util.Set;

/** Resolves the values of a method's parameters from its callers, possibly in other artifacts. */
public interface CallResolver {

    /**
     * Resolves the values of a method's parameters from its callers: the constants they pass,
     * and, where a caller passes on its own parameter or a field stored from one, those its
     * callers pass, as far up as values are passed on.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @param params the parameters to resolve, one bit per parameter index
     * @return the constants passed by callers, each with the call site passing it, in a stable
     *     order; empty if none
     */
    List<Callers.Hit> resolve(String method, long params);

    /**
     * Resolves the values of a method's parameters from its callers, as {@link #resolve(String,
     * long)}, collecting why the answer may be incomplete.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @param params the parameters to resolve, one bit per parameter index
     * @param gaps receives each gap found, located
     * @return the constants passed by callers, each with the call site passing it
     */
    default List<Callers.Hit> resolve(String method, long params, Flow.Gaps gaps) {
        return resolve(method, params);
    }

    /**
     * Resolves where constants selected by a method's parameters are chosen: up its callers as far
     * as the arguments passed for those parameters depend on the callers' own parameters.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @param selectors the parameters selecting the constants, one bit per parameter index
     * @param consts the constants
     * @param open whether the value may also be other than the constants
     * @return where they're chosen; at the call where the resolver doesn't know callers
     */
    default Callers.Selected select(String method, long selectors, Set<Object> consts, boolean open) {
        return new Callers.Selected(List.of(), true);
    }

    /**
     * Resolves where constants selected by a method's parameters are chosen, as {@link
     * #select(String, long, Set, boolean)} does, each caller passing constants given those the
     * call evaluates to with them (see {@link Analyzer#specializedCalls}).
     *
     * @param method the method, {@code owner.name+descriptor}
     * @param selectors the parameters selecting the constants, one bit per parameter index
     * @param consts the constants
     * @param open whether the value may also be other than the constants
     * @param call the call whose argument it is, in {@code method}
     * @param arg the argument's index
     * @param artifact the artifact of {@code method}, by path
     * @return where they're chosen
     */
    default Callers.Selected select(String method, long selectors, Set<Object> consts, boolean open, CallSite call, int arg,
            String artifact) {
        return select(method, selectors, consts, open);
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
        return resolve(stored.method(), 1L << stored.index());
    }

    /**
     * Returns the calls that may run a method, through supertypes too, in any analyzed artifact,
     * each with its caller's interpretation there: for following objects a method returns to
     * callers in other artifacts.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @return the calls, in a stable order; empty where the resolver doesn't know calls, which
     *     keeps objects within their artifact
     */
    default List<Callers.Call> callsReaching(String method) {
        return List.of();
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
     * What methods of other analyzed artifacts return, for interpreting an artifact's methods.
     *
     * @param artifact the artifact, by path
     * @return the summaries; none by default
     */
    default ExternalReturns returns(String artifact) {
        return ExternalReturns.NONE;
    }
}
