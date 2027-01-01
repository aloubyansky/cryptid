package io.github.aloubyansky.cryptid.bytecode;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.program.Types;

/**
 * Interpreted methods by id, for following objects between them: the methods a graph is built
 * from and, in an implementation that can, others it reaches, interpreted on demand.
 *
 * <p>
 * A method is an {@code int} id, valid within its source only. Lookups go through the source
 * whether a method is one the graph was built from or not, so that the graph walks one way.
 */
public interface MethodSource {

    /**
     * A call site that may run a method.
     *
     * @param method the id of the method the call is in
     * @param site the call site
     */
    record Caller(int method, CallSite site) {
    }

    /**
     * The methods the source was made for, which a graph summarizes up front.
     *
     * @return their ids, in a fixed order
     */
    int[] methods();

    /**
     * The method a call runs when it isn't dispatched to an override, as its caller sees it.
     *
     * @param caller the id of the method the call is in
     * @param call the call site
     * @return the id of the method called, or {@code -1} if the source has none
     */
    int target(int caller, CallSite call);

    /**
     * The call sites that may run a method.
     *
     * @param method the method's id
     * @return the calls, each with the method it's in, in a fixed order; empty if none
     */
    List<Caller> callers(int method);

    /**
     * A call of one of the methods, for a {@link CallChain}.
     *
     * @param method the id of the method the call is in
     * @param call the call site
     * @return the call
     */
    Call call(int method, CallSite call);

    /**
     * The id of a method on a {@link CallChain}, also one the source wasn't made with, e.g. a
     * constructor only passing a name on to another.
     *
     * @param method the method's interpretation, giving the calls of the chain
     * @param artifact the artifact it's in, or {@code null} for the one the source was made for
     * @return the id, or {@code -1} if the source can't have it
     */
    int id(MethodResult method, ArtifactCoordinates artifact);

    /**
     * A method's interpretation.
     *
     * @param method the method's id
     * @return its call sites and returned value, or {@code null} if it can't be read
     */
    MethodResult result(int method);

    /**
     * The artifact a method is in, for the occurrences of its calls.
     *
     * @param method the method's id
     * @return the artifact, or {@code null} where it's the one the source was made for
     */
    ArtifactCoordinates artifact(int method);

    /**
     * The class table a method's calls are matched against specs with: its artifact's view.
     *
     * @param method the method's id
     * @return the types
     */
    Types types(int method);

    /**
     * The methods of one interpretation, e.g. a JAR's, with no others: a call runs the method of
     * its exact signature, or the one its class inherits, where there's one, and only these methods' calls are callers.
     *
     * @param methods the methods; ids are their indexes
     * @param types the class table their calls see
     * @return the source
     */
    static MethodSource of(List<MethodResult> methods, Types types) {
        return new Interpreted(methods, types);
    }

    /** {@link #of(List, Types)}. */
    final class Interpreted implements MethodSource {

        private final List<MethodResult> results;
        private final Types types;
        private final int[] ids;
        /** owner -> name+descriptor -> id, looked up without building a call's signature */
        private final Map<String, Map<String, Integer>> byOwner = new HashMap<>();
        private final List<List<Caller>> callers;

        private Interpreted(List<MethodResult> results, Types types) {
            this.results = List.copyOf(results);
            this.types = types;
            this.ids = new int[this.results.size()];
            for (int i = 0; i < ids.length; i++) {
                ids[i] = i;
                final String key = this.results.get(i).method();
                final int dot = key.indexOf('.');
                // of a method given twice, the last is the one calls run
                byOwner.computeIfAbsent(key.substring(0, dot), k -> new HashMap<>()).put(key.substring(dot + 1), i);
            }
            this.callers = new ArrayList<>(ids.length);
            for (int i = 0; i < ids.length; i++) {
                callers.add(new ArrayList<>(0));
            }
            for (int i = 0; i < ids.length; i++) {
                for (CallSite cs : this.results.get(i).calls()) {
                    final int callee = target(i, cs);
                    if (callee >= 0) {
                        callers.get(callee).add(new Caller(i, cs));
                    }
                }
            }
        }

        @Override
        public int[] methods() {
            return ids.clone();
        }

        @Override
        public int target(int caller, CallSite call) {
            final String runs = call.runs(types);
            if (runs != null) {
                return id(runs);
            }
            final Map<String, Integer> members = byOwner.get(call.owner());
            // the member key is built only for a class the source has methods of, or that inherits them
            Integer id = members == null ? null : members.get(call.name() + call.descriptor());
            if (id == null && !call.name().equals("<init>")) {
                final String declared = types.declared(call.owner(), call.name() + call.descriptor());
                return declared == null ? -1 : id(declared);
            }
            return id == null ? -1 : id;
        }

        private int id(String method) {
            final int dot = method.indexOf('.');
            final Map<String, Integer> members = byOwner.get(method.substring(0, dot));
            final Integer id = members == null ? null : members.get(method.substring(dot + 1));
            return id == null ? -1 : id;
        }

        @Override
        public Call call(int method, CallSite call) {
            return new Call(results.get(method), call, null, "");
        }

        @Override
        public int id(MethodResult method, ArtifactCoordinates artifact) {
            final String key = method.method();
            final int dot = key.indexOf('.');
            final Map<String, Integer> members = byOwner.get(key.substring(0, dot));
            final Integer id = members == null ? null : members.get(key.substring(dot + 1));
            // calls are compared by identity: another interpretation's aren't this one's
            return id == null || results.get(id) != method ? -1 : id;
        }

        @Override
        public List<Caller> callers(int method) {
            return callers.get(method);
        }

        @Override
        public MethodResult result(int method) {
            return results.get(method);
        }

        @Override
        public ArtifactCoordinates artifact(int method) {
            return null;
        }

        @Override
        public Types types(int method) {
            return types;
        }
    }
}
