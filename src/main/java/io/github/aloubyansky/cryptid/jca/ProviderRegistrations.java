package io.github.aloubyansky.cryptid.jca;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.BiConsumer;
import java.util.stream.Collectors;

import io.github.aloubyansky.cryptid.bytecode.AVal;
import io.github.aloubyansky.cryptid.bytecode.Analyzer;
import io.github.aloubyansky.cryptid.bytecode.CallSite;
import io.github.aloubyansky.cryptid.bytecode.MethodResult;
import io.github.aloubyansky.cryptid.program.CalledMethod;
import io.github.aloubyansky.cryptid.program.ClassInfo;
import io.github.aloubyansky.cryptid.program.JarModels;

/**
 * A provider's JCA registrations, read from its JAR's bytecode, never run: the services it
 * registers, key to class names, and its aliases (roadmap 3b, approaches 2 and 5).
 *
 * <p>
 * The facts given by hand are the JDK's: {@code java.security.Provider#put} registers a key, and
 * what {@code StringBuilder} and {@code String} do with strings; and one of Bouncy Castle's, its
 * {@code ASN1ObjectIdentifier} ({@code new ASN1ObjectIdentifier(String)}, {@code branch}). Each
 * {@code put} on a provider in the JAR is evaluated with the values the {@link Analyzer} records,
 * and through the callers of its method where the key comes from a parameter, one caller at a time,
 * so that parameters stay correlated: {@code addSignatureAlgorithm(provider, "SHA256", "RSA", ...)}
 * gives {@code SHA256WITHRSA}, not every digest crossed with every scheme. Chains of callers end
 * where they would repeat, not at a depth. A {@code put} in an {@code if} on {@code String.equals},
 * at its method or at a caller's call on the way, counts for the callers whose values pass the
 * test: Bouncy Castle's {@code addPSSSignature} registers {@code SHA256WITHRSASSA-PSS} only for
 * {@code mgf} {@code MGF1}, not for {@code SHAKE128}.
 *
 * <p>
 * What it misses are registrations built from data, which the {@link Analyzer} doesn't track:
 * keys iterated from collections or arrays, e.g. Bouncy Castle's composite and MQOM registrations;
 * and keys concatenated from parameters with {@code invokedynamic}, as javac compiles {@code +} for
 * Java 9 and later, which the {@link Analyzer} folds for constants only. Bouncy Castle targets Java
 * 8, where {@code +} is a {@code StringBuilder} chain, which is read.
 */
public final class ProviderRegistrations {

    /**
     * What reading a JAR gives.
     *
     * @param sinks the {@code put} calls on a provider evaluated
     * @param keys the keys read, as written
     * @param partial keys with a part not known, written with {@code ?} there
     * @param partialAt the outermost method of each evaluation giving a partial key, with counts
     * @param aliases alias key, upper case -> the name it is an alias for, as read; {@code a|b} if
     *        it may be several
     * @param services service key, as read -> the class names registered for it
     * @param registeredIn registered class name -> the outermost method of each evaluation registering
     *        it, {@code owner.name+descriptor}: where it's reached, so is the registration
     */
    public record Registrations(int sinks, Set<String> keys, Set<String> partial, Map<String, Integer> partialAt,
            Map<String, String> aliases, Map<String, Set<String>> services, Map<String, Set<String>> registeredIn) {

        /** Sorted, unmodifiable copies: the same iteration order however they were made, e.g. read from a cache. */
        public Registrations {
            keys = Collections.unmodifiableSet(new TreeSet<>(keys));
            partial = Collections.unmodifiableSet(new TreeSet<>(partial));
            partialAt = Collections.unmodifiableMap(new TreeMap<>(partialAt));
            aliases = Collections.unmodifiableMap(new TreeMap<>(aliases));
            services = sorted(services);
            registeredIn = sorted(registeredIn);
        }

        private static Map<String, Set<String>> sorted(Map<String, Set<String>> map) {
            final Map<String, Set<String>> result = new TreeMap<>();
            map.forEach((k, v) -> result.put(k, Collections.unmodifiableSet(new TreeSet<>(v))));
            return Collections.unmodifiableMap(result);
        }
    }

    private ProviderRegistrations() {
    }

    /**
     * Reads the registrations of a JAR, interpreting the methods registering, their callers, and
     * the methods their values depend on.
     *
     * @param jar the JAR's classes
     * @return the registrations; empty if the JAR registers nothing on a provider
     */
    public static Registrations read(JarModels jar) {
        return read(new Analyzer(jar));
    }

    /**
     * Reads the registrations of the classes added to an analyzer, interpreting only what
     * registering needs: the methods registering, their callers, through which keys are evaluated,
     * and the methods their values depend on, e.g. static initializers of OIDs. The same as
     * interpreting all methods, in a fraction of the time: bcprov 1.86's in 1 s instead of 6.6.
     *
     * @param analyzer an analyzer with classes added, not interpreted yet
     * @return the registrations
     */
    public static Registrations read(Analyzer analyzer) {
        analyzer.recordGuards();
        final Interpreted types = new Interpreted(List.of(), analyzer.classInfos());
        final Set<String> sinks = analyzer.methodsCalling(cs -> isPut(cs, types) || isService(cs));
        if (sinks.isEmpty()) {
            return read(List.of(), analyzer.classInfos());
        }
        return read(analyzer.analyze(analyzer.closure(analyzer.withCallers(sinks))), analyzer.classInfos());
    }

    /**
     * Reads the registrations of interpreted methods.
     *
     * @param results the methods, e.g. all of a JAR's, interpreted with {@link Analyzer#recordGuards()}
     *        for registrations made in an {@code if} on a parameter
     * @param classes the classes they're in, by internal name
     * @return the registrations
     */
    public static Registrations read(List<MethodResult> results, Map<String, ClassInfo> classes) {
        final Interpreted program = new Interpreted(results, classes);
        int sinks = 0;
        final Set<String> keys = new TreeSet<>();
        final Set<String> partial = new TreeSet<>();
        final Map<String, Integer> partialAt = new TreeMap<>();
        for (CallSite cs : program.calls) {
            if (isPut(cs, program) || isService(cs)) {
                sinks++;
                program.evalSink(cs, (k, where) -> {
                    if (k.contains(UNKNOWN)) {
                        partial.add(k.replace(UNKNOWN, "?"));
                        partialAt.merge(where, 1, Integer::sum);
                    } else {
                        keys.add(k);
                    }
                });
            }
        }
        return new Registrations(sinks, Collections.unmodifiableSet(keys), Collections.unmodifiableSet(partial),
                Collections.unmodifiableMap(partialAt), Collections.unmodifiableMap(program.aliases),
                Collections.unmodifiableMap(program.services), program.registeredIn);
    }

    /** A legacy registration: {@code Provider.put(key, className)} on a provider. */
    private static boolean isPut(CalledMethod cs, Interpreted program) {
        return cs.name().equals("put") && cs.descriptor().equals("(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;")
                && program.isSubtype(cs.owner(), "java/security/Provider");
    }

    /**
     * A registration as the JDK's providers make them: {@code new Provider.Service(provider, type,
     * algorithm, className, aliases, attributes)}, registered with {@code putService}.
     */
    private static boolean isService(CalledMethod cs) {
        return cs.owner().equals("java/security/Provider$Service") && cs.name().equals("<init>") && cs.descriptor()
                .equals("(Ljava/security/Provider;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/util/List;Ljava/util/Map;)V");
    }

    private static final String UNKNOWN = "\u0000?";
    private static final int MAX_VALUES = 512;
    private static final String OID = "org/bouncycastle/asn1/ASN1ObjectIdentifier";

    /** Thrown when a value needs the caller of the method at a level of the evaluation. */
    private static final class NeedsCaller extends RuntimeException {
        final Context context;

        NeedsCaller(Context context) {
            super(null, null, false, false);
            this.context = context;
        }
    }

    /**
     * Where a value is evaluated: a method, with the call sites it is assumed to be called from,
     * innermost first, as far as they are bound.
     */
    private record Context(String method, List<CallSite> callers) {
    }

    /** The analyzed JAR's call sites, indexed, and the registrations evaluated from them. */
    private static final class Interpreted {

        final List<CallSite> calls = new ArrayList<>();
        final Map<Integer, CallSite> creators = new HashMap<>();
        final Map<Integer, CallSite> byId = new HashMap<>();
        /** name+descriptor -> call sites with them. */
        final Map<String, List<CallSite>> byCallee = new HashMap<>();
        final Map<String, ClassInfo> classes;
        final Map<String, Set<String>> supertypes = new HashMap<>();
        /** Origins being evaluated, per context and level: a builder appended to in a loop is its own receiver. */
        private final Set<List<Object>> inProgress = new HashSet<>();
        /** Alias key, upper case -> the name it is an alias for, as read. */
        final Map<String, String> aliases = new TreeMap<>();
        /** Service key -> registered class names. */
        final Map<String, Set<String>> services = new TreeMap<>();
        /** Registered class name -> the outermost method of each evaluation registering it. */
        final Map<String, Set<String>> registeredIn = new TreeMap<>();

        Interpreted(List<MethodResult> results, Map<String, ClassInfo> classes) {
            this.classes = classes;
            for (MethodResult m : results) {
                for (CallSite cs : m.calls()) {
                    calls.add(cs);
                    byId.put(cs.id(), cs);
                    if (cs.created() >= 0) {
                        creators.put(cs.created(), cs);
                    }
                    byCallee.computeIfAbsent(cs.name() + cs.descriptor(), k -> new ArrayList<>()).add(cs);
                }
            }
        }

        boolean isSubtype(String type, String supertype) {
            return supertypes(type).contains(supertype);
        }

        private Set<String> supertypes(String type) {
            final Set<String> cached = supertypes.get(type);
            if (cached != null) {
                return cached;
            }
            final Set<String> result = new LinkedHashSet<>();
            final List<String> todo = new ArrayList<>(List.of(type));
            while (!todo.isEmpty()) {
                final String t = todo.remove(todo.size() - 1);
                if (!result.add(t)) {
                    continue;
                }
                final ClassInfo ci = classes.get(t);
                if (ci != null) {
                    if (ci.superclass() != null) {
                        todo.add(ci.superclass());
                    }
                    todo.addAll(ci.interfaces());
                } else if (t.startsWith("java/")) {
                    // JDK supertypes of what the JAR extends, as far as needed here
                    if (t.equals("java/security/Provider")) {
                        todo.add("java/util/Properties");
                    }
                }
            }
            supertypes.put(type, result);
            return result;
        }

        /** The call sites that may run a method: same name and descriptor, on a related type. */
        List<CallSite> callers(String method) {
            final int dot = method.indexOf('.');
            final String owner = method.substring(0, dot);
            final String nameAndDescriptor = method.substring(dot + 1);
            final List<CallSite> result = new ArrayList<>();
            for (CallSite cs : byCallee.getOrDefault(nameAndDescriptor, List.of())) {
                if (cs.owner().equals(owner) || isSubtype(owner, cs.owner()) || isSubtype(cs.owner(), owner)) {
                    result.add(cs);
                }
            }
            return result;
        }

        /** The keys a sink may put, binding callers level by level as the values need them. */
        void evalSink(CallSite sink, BiConsumer<String, String> out) {
            evalSink(sink, new ArrayList<>(), out);
        }

        private void evalSink(CallSite sink, List<CallSite> chain, BiConsumer<String, String> out) {
            final Context top = new Context(sink.method(), chain);
            final String method = chain.isEmpty() ? sink.method() : chain.get(chain.size() - 1).method();
            try {
                // key and value in the same frames, so that an alias is paired with its own target
                // a service's key is its type and algorithm, as Provider.Service registers it
                final boolean service = isService(sink);
                final Set<String> keys = service
                        ? concat(concat(eval(sink.args()[1], top, 0), Set.of(".")), eval(sink.args()[2], top, 0))
                        : eval(sink.args()[0], top, 0);
                final Set<String> values = eval(sink.args()[service ? 3 : 1], top, 0);
                if (excluded(sink, top, method)) {
                    return;
                }
                for (String k : keys) {
                    out.accept(k, method);
                    if (!k.startsWith("Alg.Alias.") && !k.contains(UNKNOWN) && !k.contains(" ")) {
                        for (String v : values) {
                            if (!v.contains(UNKNOWN)) {
                                services.computeIfAbsent(k, x -> new TreeSet<>()).add(v);
                                registeredIn.computeIfAbsent(v, x -> new TreeSet<>()).add(method);
                            }
                        }
                    }
                    if (k.startsWith("Alg.Alias.") && !k.contains(UNKNOWN) && values.size() == 1
                            && !values.iterator().next().contains(UNKNOWN)) {
                        // targets differing in case only are one name, as the JCA looks names up
                        aliases.merge(k.toUpperCase(Locale.ROOT), values.iterator().next(),
                                (a, b) -> Arrays.stream(a.split("\\|")).anyMatch(b::equalsIgnoreCase) ? a : a + "|" + b);
                    }
                }
            } catch (NeedsCaller nc) {
                if (nc.context != top) {
                    out.accept(UNKNOWN, method + " (unbound)");
                    return;
                }
                final List<CallSite> callers = callers(method);
                if (callers.isEmpty()) {
                    out.accept(UNKNOWN, method + " (no callers)");
                    return;
                }
                for (CallSite c : callers) {
                    if (chain.contains(c)) {
                        continue;
                    }
                    final List<CallSite> longer = new ArrayList<>(chain);
                    longer.add(c);
                    evalSink(sink, longer, out);
                }
            }
        }

        /**
         * Whether the context fails a guard on the way to the sink: a {@code String.equals} test
         * the sink, or a caller's call at its level, needs one result of, whose sides are one
         * known string each, giving the other result. A test needing a caller not bound yet binds
         * callers, unless there are none, when it's unknown and doesn't exclude.
         */
        private boolean excluded(CallSite sink, Context ctx, String method) {
            for (int level = 0; level <= ctx.callers().size(); level++) {
                final CallSite at = level == 0 ? sink : ctx.callers().get(level - 1);
                for (Map.Entry<Integer, Boolean> g : at.guards().entrySet()) {
                    final CallSite test = byId.get(g.getKey());
                    if (test == null || test.args().length != 1) {
                        continue;
                    }
                    final Set<String> left;
                    final Set<String> right;
                    try {
                        left = eval(test.receiver(), ctx, level);
                        right = eval(test.args()[0], ctx, level);
                    } catch (NeedsCaller nc) {
                        if (nc.context == ctx && !callers(method).isEmpty()) {
                            throw nc;
                        }
                        continue;
                    }
                    if (left.size() == 1 && right.size() == 1 && !left.iterator().next().contains(UNKNOWN)
                            && !right.iterator().next().contains(UNKNOWN)
                            && left.iterator().next().equals(right.iterator().next()) != g.getValue()) {
                        return true;
                    }
                }
            }
            return false;
        }

        /**
         * The strings a value may be, at a level of a context: level 0 is the context's method,
         * level i the method of its i-th caller.
         */
        Set<String> eval(AVal v, Context ctx, int level) {
            final Set<String> result = new LinkedHashSet<>();
            if (v.anyConst()) {
                result.add(UNKNOWN);
            }
            for (Object c : v.consts()) {
                result.add(String.valueOf(c));
            }
            for (int p = 0; p < 63; p++) {
                if ((v.params() & (1L << p)) != 0) {
                    if (level >= ctx.callers().size()) {
                        throw new NeedsCaller(ctx);
                    }
                    final CallSite caller = ctx.callers().get(level);
                    result.addAll(p < caller.args().length ? eval(caller.args()[p], ctx, level + 1) : Set.of(UNKNOWN));
                }
            }
            final String method = level == 0 ? ctx.method() : ctx.callers().get(level - 1).method();
            for (int o : v.createdSites()) {
                final CallSite creator = creators.get(o);
                if (creator == null) {
                    result.add(UNKNOWN);
                } else if (creator.method().equals(method)) {
                    final List<Object> key = List.of(o, System.identityHashCode(ctx), level);
                    if (!inProgress.add(key)) {
                        result.add(UNKNOWN);
                        continue;
                    }
                    try {
                        result.addAll(object(creator, ctx, level));
                    } finally {
                        inProgress.remove(key);
                    }
                } else {
                    // created in another method, e.g. an OID in a static initializer: evaluated on its own
                    final Context other = new Context(creator.method(), List.of());
                    final List<Object> key = List.of(o, "other");
                    if (!inProgress.add(key)) {
                        result.add(UNKNOWN);
                        continue;
                    }
                    try {
                        result.addAll(object(creator, other, 0));
                    } catch (NeedsCaller nc) {
                        if (nc.context != other) {
                            throw nc;
                        }
                        result.add(UNKNOWN);
                    } finally {
                        inProgress.remove(key);
                    }
                }
            }
            if (result.isEmpty()) {
                result.add(UNKNOWN);
            }
            return cap(result);
        }

        /** The string an object created by a call stands for, if it is one this knows. */
        private Set<String> object(CallSite cs, Context ctx, int level) {
            final String owner = cs.owner();
            final String name = cs.name();
            final boolean builder = owner.equals("java/lang/StringBuilder") || owner.equals("java/lang/StringBuffer");
            if (builder && name.equals("toString")) {
                return eval(cs.receiver(), ctx, level);
            }
            if (builder && name.equals("append")) {
                final Set<String> head = eval(cs.receiver(), ctx, level);
                final Set<String> tail = cs.descriptor().startsWith("(C)") ? chars(cs.args()[0])
                        : eval(cs.args()[0], ctx, level);
                return concat(head, tail);
            }
            if (builder && name.equals("<init>")) {
                return cs.descriptor().equals("()V") || cs.descriptor().equals("(I)V") ? Set.of("")
                        : eval(cs.args()[0], ctx, level);
            }
            if (owner.equals(OID) && name.equals("<init>") && cs.descriptor().equals("(Ljava/lang/String;)V")) {
                return eval(cs.args()[0], ctx, level);
            }
            if (owner.equals(OID) && name.equals("branch")) {
                return concat(concat(eval(cs.receiver(), ctx, level), Set.of(".")), eval(cs.args()[0], ctx, level));
            }
            if (owner.equals(OID) && (name.equals("getId") || name.equals("toString") || name.equals("intern"))) {
                return eval(cs.receiver(), ctx, level);
            }
            if (name.equals("valueOf") && owner.equals("java/lang/String") && cs.args().length == 1) {
                return eval(cs.args()[0], ctx, level);
            }
            if (owner.equals("java/lang/String") && name.equals("concat")) {
                return concat(eval(cs.receiver(), ctx, level), eval(cs.args()[0], ctx, level));
            }
            if (owner.equals("java/lang/String") && (name.equals("toUpperCase") || name.equals("toLowerCase"))) {
                return eval(cs.receiver(), ctx, level).stream()
                        .map(s -> s.contains(UNKNOWN) ? s
                                : name.equals("toUpperCase") ? s.toUpperCase(Locale.ROOT)
                                        : s.toLowerCase(Locale.ROOT))
                        .collect(Collectors.toCollection(LinkedHashSet::new));
            }
            if (name.equals("toString") && cs.args().length == 0 && !cs.isStatic()) {
                // an object's toString of something this knows, e.g. an OID passed as Object
                return eval(cs.receiver(), ctx, level);
            }
            return Set.of(UNKNOWN);
        }

        private static Set<String> chars(AVal v) {
            if (v.consts().isEmpty()) {
                return Set.of(UNKNOWN);
            }
            return v.consts().stream()
                    .map(c -> c instanceof Integer i ? String.valueOf((char) i.intValue()) : String.valueOf(c))
                    .collect(Collectors.toCollection(LinkedHashSet::new));
        }

        private static Set<String> concat(Set<String> a, Set<String> b) {
            if ((long) a.size() * b.size() > MAX_VALUES) {
                return Set.of(UNKNOWN);
            }
            final Set<String> result = new LinkedHashSet<>();
            for (String x : a) {
                for (String y : b) {
                    result.add(x + y);
                }
            }
            return result;
        }

        private static Set<String> cap(Set<String> s) {
            return s.size() > MAX_VALUES ? Set.of(UNKNOWN) : s;
        }
    }
}
