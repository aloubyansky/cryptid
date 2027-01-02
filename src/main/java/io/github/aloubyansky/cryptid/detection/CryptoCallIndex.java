package io.github.aloubyansky.cryptid.detection;

import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.Limit;
import io.github.aloubyansky.cryptid.bytecode.AVal;
import io.github.aloubyansky.cryptid.bytecode.Call;
import io.github.aloubyansky.cryptid.bytecode.CallChain;
import io.github.aloubyansky.cryptid.bytecode.CallResolver;
import io.github.aloubyansky.cryptid.bytecode.CallSite;
import io.github.aloubyansky.cryptid.bytecode.MethodResult;
import io.github.aloubyansky.cryptid.bytecode.ObjectCallResolver;
import io.github.aloubyansky.cryptid.bytecode.ObjectCallResolver.KnownCall;
import io.github.aloubyansky.cryptid.program.Types;
import io.github.aloubyansky.cryptid.spec.CryptoApiMatcher;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.ApiSpec;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.ObjectKind;

/**
 * The calls to specified crypto APIs in the methods of an artifact, and those on the same crypto object, also in other
 * methods: the facts detection works from. Objects are followed by an {@link ObjectCallResolver}; this class says which
 * calls the specs know, and what they say of them.
 */
public final class CryptoCallIndex {

    /**
     * A call to a specified crypto API.
     *
     * @param call the call, with its method and artifact
     * @param spec the API's spec
     */
    public record CryptoApiCall(Call call, ApiSpec spec) {

        /**
         * The call site.
         *
         * @return the site
         */
        public CallSite site() {
            return call.call();
        }
    }

    /**
     * A call reached from an object, with the chain it was reached by.
     *
     * @param call the call
     * @param path the calls followed into callees to reach it
     */
    public record Reached(CryptoApiCall call, CallChain path) {
    }

    /**
     * The calls of an object.
     *
     * @param calls the calls
     * @param limited whether {@link Limit#PLACES_PER_OBJECT} ended the search, so that some may be missing
     */
    record CallsOn(List<Reached> calls, boolean limited) {
    }

    /**
     * The objects a value may be.
     *
     * @param ids the objects
     * @param limited whether {@link Limit#PLACES_PER_OBJECT} ended the search, so that some may be missing
     */
    record Objects(List<ObjectId> ids, boolean limited) {
    }

    private final ObjectCallResolver objects;
    /** The known calls, once per spec matching each. */
    private final Map<CallSite, List<CryptoApiCall>> specified = new IdentityHashMap<>();

    /**
     * Indexes methods of an artifact.
     *
     * @param methods the methods
     * @param program gives other methods, and callers
     * @param types the class table as the artifact sees it
     * @param artifact the artifact, or {@code null} if it has no coordinates
     * @param matcher the spec matcher
     */
    public CryptoCallIndex(List<MethodResult> methods, CallResolver program, Types types,
            ArtifactCoordinates artifact, CryptoApiMatcher matcher) {
        this.objects = new ObjectCallResolver(program, types, artifact, methods, (call, seen) -> {
            final List<ApiSpec> specs = matcher.match(call.call(), seen);
            if (specs.isEmpty()) {
                return null;
            }
            final List<CryptoApiCall> calls = new ArrayList<>(specs.size());
            boolean creates = false;
            boolean returnsReceiver = false;
            for (ApiSpec s : specs) {
                calls.add(new CryptoApiCall(call, s));
                creates |= s.creates() != null;
                returnsReceiver |= s.returnsReceiver();
            }
            specified.put(call.call(), calls);
            return new KnownCall(creates, returnsReceiver);
        });
    }

    /**
     * All calls to specified APIs in the methods indexed.
     *
     * @return the calls, by method and then in bytecode order; a call matching several specs once per spec
     */
    public List<CryptoApiCall> calls() {
        final List<CryptoApiCall> result = new ArrayList<>();
        for (Call c : objects.calls()) {
            result.addAll(specified.get(c.call()));
        }
        return result;
    }

    /**
     * The calls that report findings on their own.
     *
     * @return the calls to root APIs, by method and then in bytecode order
     */
    public List<CryptoApiCall> roots() {
        return calls().stream().filter(c -> c.spec().root()).toList();
    }

    /**
     * The objects a value may be, see {@link ObjectCallResolver#objects}.
     *
     * @param at the call whose value it is
     * @param value the value
     * @param path the chain {@code at} was reached by
     * @return the objects a specified API creates or is called on
     */
    Objects objects(CryptoApiCall at, AVal value, CallChain path) {
        final ObjectCallResolver.Objects found = objects.objects(at.call(), value, path);
        return new Objects(found.objects().stream().map(o -> new ObjectId(o, 0)).toList(), found.limited());
    }

    /**
     * What an object is, as the specs say of the call creating it.
     *
     * @param id the object, created at a site
     * @return its kind, or {@code null} if no specified API creates it
     */
    ObjectKind creates(ObjectId id) {
        final Call creation = objects.creation(id.object());
        if (creation != null) {
            for (CryptoApiCall c : specified.get(creation.call())) {
                if (c.spec().creates() != null) {
                    return c.spec().creates();
                }
            }
        }
        return null;
    }

    /**
     * The calls creating an object, and those on it, wherever it's passed or returned to.
     *
     * @param id the object, created at a site
     * @return the calls, each once: those of the method creating it in bytecode order, then those
     *         of other methods
     */
    CallsOn calls(ObjectId id) {
        final ObjectCallResolver.CallsOn found = objects.callsOn(id.object());
        final List<Reached> result = new ArrayList<>();
        for (ObjectCallResolver.Reached r : found.calls()) {
            for (CryptoApiCall c : specified.get(r.call().call())) {
                result.add(new Reached(c, r.chain()));
            }
        }
        return new CallsOn(result, found.limited());
    }
}
