package io.github.aloubyansky.cryptid.model;

import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;

import com.ibm.engine.model.IValue;
import com.ibm.engine.model.context.IDetectionContext;
import com.ibm.engine.rule.IBundle;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.IPrimitive;
import com.ibm.mapper.model.InitializationVectorLength;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.NodeOrigin;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.SecretKey;
import com.ibm.mapper.model.collections.AbstractAssetCollection;
import com.ibm.mapper.utils.DetectionLocation;

import io.github.aloubyansky.cryptid.detection.CryptoDetector;
import io.github.aloubyansky.cryptid.detection.CryptoEvent;
import io.github.aloubyansky.cryptid.detection.Detection;
import io.github.aloubyansky.cryptid.detection.DetectionSite;

/**
 * Assembles the crypto model nodes of a {@link Detection} tree: translates each event's action
 * and values into nodes, and attaches the nodes of the events it leads to onto its own. The result
 * is a forest of asset trees, before reorganizing and enriching.
 *
 * <p>
 * The rules are those of sonar-cryptography's translation of its detection stores, written
 * out so they no longer depend on its engine:
 *
 * <ul>
 * <li>An event's own nodes are keyed by argument index, {@code -1} for its action.
 * <li>A child's nodes attach to the parent's nodes at the child's argument index; if there are
 * none there, to the parent's first nodes (the action's, else the lowest index's); if the
 * parent has no nodes at all, they become the parent's nodes. A child without nodes passes
 * the parent's nodes on to its own children.
 * <li>Attaching a node where the parent has none of its kind adds it. Where it has one, two
 * mergeable asset collections of the same kind merge; a detected node replaces a default or
 * enriched one; and a different detected node adds a copy of the parent holding it, as an
 * alternative root.
 * </ul>
 *
 * <p>
 * Children are visited by ascending argument index, calls on the object first, in the order
 * they were attached. Where a parent has no nodes, the first child with nodes becomes the
 * parent's nodes, so attachment order matters there; {@link CryptoDetector} attaches calls on an
 * object in the order of the spec's {@code next} list.
 *
 * <p>
 * Not thread-safe; one assembler per tree.
 */
final class AssetAssembler {

    /** Translates one action or value into a node, given the event's library and context. */
    @FunctionalInterface
    interface ValueTranslator {
        /**
         * Translates an action or value.
         *
         * @param library the event's library
         * @param value the action or value
         * @param context the event's context, which chooses the translator
         * @param file the source file the node is located in
         * @return the node, or empty if the translator makes none of it
         */
        Optional<INode> translate(IBundle library, IValue<DetectionSite> value, IDetectionContext context, String file);
    }

    /** Locates a node of cryptid's own model. */
    @FunctionalInterface
    interface Locator {
        /**
         * Returns where a node is.
         *
         * @param library the event's library
         * @param loc the call site
         * @param file the source file the node is located in
         * @return the location
         */
        DetectionLocation locate(IBundle library, DetectionSite loc, String file);
    }

    private final ValueTranslator translator;
    private final Locator locator;
    private final List<INode> alternatives = new ArrayList<>();

    /**
     * Creates an assembler for one event tree.
     *
     * @param translator translates each action and value with its context's translator
     * @param locator locates the nodes of cryptid's own model
     */
    AssetAssembler(ValueTranslator translator, Locator locator) {
        this.translator = translator;
        this.locator = locator;
    }

    /**
     * Assembles the nodes of an event tree.
     *
     * @param root the root event
     * @return its nodes, then the alternative roots created while attaching
     */
    List<INode> build(Detection root) {
        final Map<Integer, List<INode>> nodes = own(root);
        visitChildren(root, nodes);
        final List<INode> result = new ArrayList<>();
        nodes.values().forEach(result::addAll);
        result.addAll(alternatives);
        for (INode n : result) {
            oneIvPerAlgorithm(n, n, new IdentityHashMap<>());
        }
        return result;
    }

    /**
     * Merges the IVs under one algorithm into one node with each IV's locations: they're attached
     * under the calls giving them, e.g. an {@code init}'s {@code ENCRYPT} and another's {@code
     * DECRYPT}, and the reorganizer moves those children up to the algorithm, which holds one node
     * of a kind, so all but one IV would be lost. The children are walked in a fixed order, as the
     * first IV's location comes first among the asset's occurrences.
     *
     * @param node the node to walk
     * @param algorithm the nearest algorithm above it, or the tree's root
     * @param ivs the first IV found under each algorithm
     */
    static void oneIvPerAlgorithm(INode node, INode algorithm, Map<INode, OwnModels.InitializationVector> ivs) {
        final INode owner = node instanceof IPrimitive ? node : algorithm;
        for (INode child : ModeledFinding.children(node)) {
            if (child instanceof OwnModels.InitializationVector iv) {
                final OwnModels.InitializationVector first = ivs.putIfAbsent(owner, iv);
                if (first != null && first != iv) {
                    first.merge(iv);
                    node.removeChildOfType(OwnModels.InitializationVector.class);
                }
            } else {
                oneIvPerAlgorithm(child, owner, ivs);
            }
        }
    }

    /**
     * Nodes with each untyped key made the keys an API gives, e.g. a key pair generator's key a
     * public and a private key: sonar-cryptography's translators make one untyped {@link Key} of a
     * {@code KeyContext}, which its output writes as a secret key. Applied to finished nodes, as
     * reorganizing and enriching are written for the untyped key.
     *
     * <p>
     * The typed keys share the finished key's map of children itself, as {@code PublicKey(Key)}
     * and its siblings take the key's map, not a copy: a put or a removal on one key changes the
     * others. Copying instead would rebuild some algorithm nodes and lose what enriching named them,
     * e.g. {@code DSA-2048} as {@code DSA}. So nothing of cryptid's after this may change a key's
     * children. sonar-cryptography's output does, pushing a key's functionalities and length down to
     * its algorithm, which is safe as the push is idempotent: the second key finds them pushed and
     * comes out the same ({@code ApiKeysTest} checks it through the output).
     *
     * @param nodes the nodes
     * @param keys the keys the API gives, CycloneDX material types; empty to keep the nodes
     * @return the nodes themselves if there are no keys or no untyped key; else an unmodifiable copy
     *         with each untyped key replaced by one node per key, sharing the key's map of children
     */
    static List<INode> withKeys(List<INode> nodes, List<String> keys) {
        if (keys.isEmpty()) {
            return nodes;
        }
        boolean untyped = false;
        for (INode n : nodes) {
            untyped |= n.getClass() == Key.class;
        }
        if (!untyped) {
            return nodes;
        }
        final List<INode> result = new ArrayList<>(nodes.size() + keys.size());
        for (INode n : nodes) {
            if (n.getClass() != Key.class) {
                result.add(n);
                continue;
            }
            final Key key = (Key) n;
            for (int i = 0; i < keys.size(); i++) {
                result.add(switch (keys.get(i)) {
                    case "public-key" -> new PublicKey(key);
                    case "private-key" -> new PrivateKey(key);
                    case "secret-key" -> new SecretKey(key);
                    default -> throw new IllegalArgumentException("Not a key type: " + keys.get(i));
                });
            }
        }
        return List.copyOf(result);
    }

    /** An event's own nodes by argument index, {@code -1} for its action. */
    private Map<Integer, List<INode>> own(Detection d) {
        final Map<Integer, List<INode>> nodes = new TreeMap<>();
        final IBundle library = CryptoContexts.library(d.library());
        final IDetectionContext context = CryptoContexts.context(d.context());
        d.action().flatMap(ValueFactories::action).ifPresent(a -> (d.model().isPresent()
                ? OwnModels.create(d.model().get(), locator.locate(library, a.getLocation(), d.file()))
                : translator.translate(library, a, context, d.file()))
                .ifPresent(n -> nodes.computeIfAbsent(-1, k -> new ArrayList<>()).add(n)));
        d.values().forEach((index, values) -> {
            for (CryptoEvent.Value value : values) {
                ValueFactories.value(value).ifPresent(v -> (d.model().isPresent()
                        ? OwnModels.named(d.model().get(), v.asString(), locator.locate(library, v.getLocation(), d.file()))
                        : translator.translate(library, v, context, d.file()))
                        .ifPresent(n -> nodes.computeIfAbsent(index, k -> new ArrayList<>()).add(n)));
            }
        });
        return nodes;
    }

    /**
     * The IV an event's object is, where no argument gave its length, e.g. the caller's bytes:
     * reported without a size, beside the event's nodes, not as their parent, so that the nodes of
     * what the IV's parameters hold, e.g. a key's length, still go to the algorithm.
     */
    private Optional<INode> unsizedIv(Detection d, Map<Integer, List<INode>> nodes) {
        if (d.material().isEmpty() || d.locations().isEmpty()) {
            return Optional.empty();
        }
        for (List<INode> l : nodes.values()) {
            for (INode n : l) {
                if (n instanceof InitializationVectorLength) {
                    return Optional.empty();
                }
            }
        }
        final IBundle library = CryptoContexts.library(d.library());
        OwnModels.InitializationVector iv = null;
        for (DetectionSite loc : d.locations()) {
            final OwnModels.InitializationVector at = new OwnModels.InitializationVector(
                    locator.locate(library, loc, d.file()));
            if (iv == null) {
                iv = at;
            } else {
                iv.merge(at);
            }
        }
        return Optional.of(iv);
    }

    private void visitChildren(Detection d, Map<Integer, List<INode>> nodes) {
        for (Detection child : d.children().getOrDefault(-1, List.of())) {
            attach(-1, child, nodes);
        }
        d.children().forEach((index, children) -> {
            if (index != -1) {
                children.forEach(child -> attach(index, child, nodes));
            }
        });
    }

    private void attach(int index, Detection child, Map<Integer, List<INode>> parentNodes) {
        Map<Integer, List<INode>> childNodes = own(child);
        final List<INode> flat = new ArrayList<>();
        childNodes.values().forEach(flat::addAll);
        unsizedIv(child, childNodes).ifPresent(flat::add);
        Map<INode, List<INode>> kept = Map.of();
        if (!flat.isEmpty()) {
            final List<INode> atIndex = parentNodes.get(index);
            if (atIndex != null) {
                kept = append(atIndex, flat);
            } else if (parentNodes.isEmpty()) {
                parentNodes.put(-1, flat);
            } else {
                kept = append(parentNodes.values().iterator().next(), flat);
            }
        }
        if (childNodes.isEmpty()) {
            childNodes = parentNodes;
        } else if (!kept.isEmpty()) {
            childNodes = keptInstead(childNodes, kept);
        }
        visitChildren(child, childNodes);
    }

    /**
     * Merges nodes under parents.
     *
     * @return the nodes kept in place of those equal to one a parent had, e.g. an {@code init}'s
     *         {@code ENCRYPT} where another call's was there: what the dropped node's own children are
     *         attached to instead, so that they aren't lost, e.g. the IV given at that call
     */
    private Map<INode, List<INode>> append(List<INode> parents, List<INode> children) {
        Map<INode, List<INode>> kept = null;
        for (INode parent : List.copyOf(parents)) {
            for (INode child : children) {
                final INode in = merge(parent, child);
                if (in != child) {
                    if (kept == null) {
                        kept = new IdentityHashMap<>();
                    }
                    kept.computeIfAbsent(child, k -> new ArrayList<>(1)).add(in);
                }
            }
        }
        return kept == null ? Map.of() : kept;
    }

    /** A child's nodes, those a parent kept others for replaced by them, for attaching the child's children. */
    private static Map<Integer, List<INode>> keptInstead(Map<Integer, List<INode>> nodes, Map<INode, List<INode>> kept) {
        final Map<Integer, List<INode>> result = new TreeMap<>();
        nodes.forEach((index, list) -> {
            final List<INode> l = new ArrayList<>(list.size());
            for (INode n : list) {
                final List<INode> instead = kept.get(n);
                if (instead == null) {
                    l.add(n);
                } else {
                    for (INode i : instead) {
                        if (l.stream().noneMatch(x -> x == i)) {
                            l.add(i);
                        }
                    }
                }
            }
            result.put(index, l);
        });
        return result;
    }

    /**
     * Merges a node under a parent.
     *
     * @return the node standing for it there: itself, the parent's equal node it was dropped for,
     *         or the collection it was merged into
     */
    private INode merge(INode parent, INode child) {
        final Optional<INode> existing = parent.hasChildOfType(child.getKind());
        if (existing.isEmpty()) {
            parent.put(child);
            return child;
        }
        final INode e = existing.get();
        if (e instanceof OwnModels.InitializationVector iv && child instanceof OwnModels.InitializationVector other) {
            iv.merge(other);
            return e;
        }
        if (child instanceof AbstractAssetCollection c && e instanceof AbstractAssetCollection ec
                && c.isMergeable() && c.getClass().equals(ec.getClass())) {
            final List<INode> all = new ArrayList<>(ec.getCollection());
            all.addAll(c.getCollection());
            final AbstractAssetCollection merged = ec.createMerged(all);
            ((INode) c).getChildren().values().forEach(merged::put);
            ((INode) ec).getChildren().values().forEach(merged::put);
            parent.put(merged);
            return merged;
        }
        if (!e.is(child.getKind()) || e.asString().equals(child.asString())) {
            return e;
        }
        if (e.getOrigin() == NodeOrigin.DEFAULT || e.getOrigin() == NodeOrigin.ENRICHED) {
            if (child.getOrigin() != NodeOrigin.DETECTED) {
                return e;
            }
            parent.put(child);
        } else if (child.getOrigin() != NodeOrigin.DEFAULT && child.getOrigin() != NodeOrigin.ENRICHED) {
            final INode alternative = parent.deepCopy();
            alternative.put(child);
            alternatives.add(alternative);
        }
        return child;
    }
}
