package io.github.aloubyansky.cryptid.research;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.aloubyansky.cryptid.bytecode.AVal;
import io.github.aloubyansky.cryptid.bytecode.Analyzer;
import io.github.aloubyansky.cryptid.bytecode.CallSite;
import io.github.aloubyansky.cryptid.bytecode.ClassInfo;
import io.github.aloubyansky.cryptid.bytecode.JarCache;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Provider;
import java.util.ArrayList;
import java.util.Collection;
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
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Research, roadmap step 3b, approach 2: Bouncy Castle's provider registrations read from bcprov's
 * bytecode, compared with the providers' own service tables.
 *
 * <p>The only fact given by hand is a JDK one: {@code java.security.Provider#put} registers a key.
 * Each {@code put} on a provider in the JAR is evaluated with the values the {@link Analyzer}
 * records, and through the callers of its method where the key comes from a parameter, one caller
 * at a time so that parameters stay correlated. {@code StringBuilder} chains and Bouncy Castle's
 * {@code ASN1ObjectIdentifier} ({@code new ASN1ObjectIdentifier(String)}, {@code branch}) are
 * rebuilt from the call sites that created them.
 *
 * <p>The reference is the key set of {@code BouncyCastleProvider} and {@code
 * BouncyCastlePQCProvider}, instantiated from the release's JAR in a class loader of its own. That
 * runs Bouncy Castle's code, which is fine for a reference in a test, and is what cryptid itself
 * never does. Attribute keys (with a space) are left out on both sides.
 *
 * <p>Off by default. Run with {@code mvn test -Dtest=BcRegistrationsTest -Dresearch.bc}, and
 * {@code -Dresearch.bc.releases=1.85,1.87} to choose releases (default: all). Writes {@code
 * target/research/bc-registrations.md}.
 */
@Tag("research")
class BcRegistrationsTest {

    private static final String UNKNOWN = "\u0000?";
    private static final int MAX_VALUES = 512;
    private static final int MAX_DEPTH = 8;
    private static final String OID = "org/bouncycastle/asn1/ASN1ObjectIdentifier";
    private static final Map<String, String> SIGNATURE_ALIASES = specAliases();
    private static final List<String> PROVIDERS = List.of("org.bouncycastle.jce.provider.BouncyCastleProvider",
            "org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider");

    @Test
    void registrationsAgainstProviders() throws Exception {
        final String property = System.getProperty("research.bc");
        assumeTrue(property != null, "-Dresearch.bc not set");
        final Path repo = property.isBlank() || property.equals("true")
                ? Path.of(System.getProperty("user.home"), ".m2", "repository")
                : Path.of(property);
        final String only = System.getProperty("research.bc.releases");
        final Set<String> chosen = only == null || only.isBlank() ? null : Set.of(only.split(","));

        final StringBuilder report = new StringBuilder("# Bouncy Castle provider registrations read from bytecode\n\n");
        report.append("| Release | Reference keys | Sinks | Keys read | Partial | Found | Recall | Extra | Precision | Time |\n")
                .append("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n");
        final StringBuilder details = new StringBuilder();
        for (BcSpecDriftTest.Release r : BcSpecDriftTest.releases(repo.resolve("org/bouncycastle"))) {
            if (chosen != null && !chosen.contains(r.version())) {
                continue;
            }
            final Path prov = r.jars().get(0);
            final long start = System.nanoTime();
            final Extraction e = extract(prov);
            final long millis = (System.nanoTime() - start) / 1_000_000;
            final Set<String> reference = reference(prov);

            final Set<String> read = upper(e.keys);
            final Set<String> found = new TreeSet<>(reference);
            found.retainAll(read);
            final Set<String> missed = new TreeSet<>(reference);
            missed.removeAll(read);
            final Set<String> extra = new TreeSet<>(read);
            extra.removeAll(reference);
            report.append(String.format(Locale.ROOT, "| %s | %d | %d | %d | %d | %d | %.1f%% | %d | %.1f%% | %.1f s |%n",
                    r.version(), reference.size(), e.sinks, read.size(), e.partial.size(), found.size(),
                    100.0 * found.size() / reference.size(), extra.size(), 100.0 * found.size() / Math.max(1, read.size()),
                    millis / 1000.0));

            details.append("\n## ").append(r.version()).append("\n\n");
            details.append("cryptid's `bc-signature-aliases` against the aliases read:\n\n");
            int agree = 0;
            for (Map.Entry<String, String> a : SIGNATURE_ALIASES.entrySet()) {
                final String from = resolve(e.aliases, "SIGNATURE", a.getKey());
                final String to = resolve(e.aliases, "SIGNATURE", a.getValue());
                final boolean same = from.equals(to) && read.contains("SIGNATURE." + from);
                agree += same ? 1 : 0;
                details.append("- `").append(a.getKey()).append("` -> `").append(a.getValue()).append("`: services `")
                        .append(from).append("`, `").append(to).append('`').append(same ? "" : " **differ**").append('\n');
            }
            details.append("\n").append(agree).append(" of ").append(SIGNATURE_ALIASES.size())
                    .append(" table entries name the same registered service on both sides.\n");
            details.append("\nAliases read: ").append(e.aliases.size()).append(", ambiguous: ")
                    .append(e.aliases.values().stream().filter(x -> x.contains("|")).count()).append("\n\n");
            details.append("Missed by type: ").append(byType(missed)).append("\n\n");
            details.append("Extra by type: ").append(byType(extra)).append("\n\n");
            sample(details, "Missed", missed);
            sample(details, "Extra", extra);
            details.append("Partial keys by outermost method:\n\n");
            e.partialAt.entrySet().stream().sorted(Map.Entry.<String, Integer>comparingByValue().reversed()).limit(40)
                    .forEach(x -> details.append("- ").append(x.getValue()).append(" `").append(x.getKey()).append("`\n"));
            details.append('\n');
            sample(details, "Partial (unresolved parts as ?)", new TreeSet<>(e.partial.stream()
                    .map(s -> s.replace(UNKNOWN, "?")).toList()));
        }
        final String text = report.append(details).toString();
        final Path out = Path.of("target", "research", "bc-registrations.md");
        Files.createDirectories(out.getParent());
        Files.writeString(out, text);
        System.out.println(text.substring(0, text.indexOf("\n## ")));
        System.out.println("Written to " + out.toAbsolutePath());
    }

    /** The service a name stands for: aliases followed, upper case. */
    private static String resolve(Map<String, String> aliases, String type, String name) {
        String n = name.toUpperCase(Locale.ROOT);
        for (int i = 0; i < 8; i++) {
            final String target = aliases.get("ALG.ALIAS." + type + "." + n);
            if (target == null || target.contains("|") || target.equalsIgnoreCase(n)) {
                break;
            }
            n = target.toUpperCase(Locale.ROOT);
        }
        return n;
    }

    private static Map<String, String> specAliases() {
        try {
            return CryptoApiSpecs.load().names().get("bc-signature-aliases");
        } catch (IOException ex) {
            throw new UncheckedIOException(ex);
        }
    }

    private static void sample(StringBuilder b, String title, Set<String> keys) {
        b.append(title).append(" (").append(keys.size()).append("), first 40:\n\n");
        keys.stream().limit(Integer.getInteger("research.bc.sample", 40)).forEach(k -> b.append("- `").append(k).append("`\n"));
        b.append('\n');
    }

    /** {@code Cipher: 12, Alg.Alias.Cipher: 30, ...}. */
    private static String byType(Set<String> keys) {
        final Map<String, Long> counts = keys.stream().collect(Collectors.groupingBy(k -> {
            final String rest = k.startsWith("ALG.ALIAS.") ? k.substring("ALG.ALIAS.".length()) : k;
            final int dot = rest.indexOf('.');
            final String type = dot < 0 ? rest : rest.substring(0, dot);
            return (k.startsWith("ALG.ALIAS.") ? "Alg.Alias." : "") + type;
        }, TreeMap::new, Collectors.counting()));
        return counts.entrySet().stream().map(c -> c.getKey() + " " + c.getValue()).collect(Collectors.joining(", "));
    }

    private static Set<String> upper(Collection<String> keys) {
        return keys.stream().filter(k -> !k.contains(" ")).map(k -> k.toUpperCase(Locale.ROOT))
                .collect(Collectors.toCollection(TreeSet::new));
    }

    /** The providers' keys, from instances loaded from the JAR alone. */
    private static Set<String> reference(Path prov) throws Exception {
        final Set<String> keys = new TreeSet<>();
        try (URLClassLoader loader = new URLClassLoader(new URL[] {prov.toUri().toURL()}, ClassLoader.getPlatformClassLoader())) {
            for (String name : PROVIDERS) {
                final Provider p;
                try {
                    p = (Provider) Class.forName(name, true, loader).getDeclaredConstructor().newInstance();
                } catch (ClassNotFoundException ex) {
                    continue;
                }
                for (Object k : p.keySet()) {
                    keys.add(k.toString());
                }
            }
        }
        return upper(keys);
    }

    /** What reading the JAR gives. */
    static final class Extraction {
        int sinks;
        final Set<String> keys = new TreeSet<>();
        final Set<String> partial = new TreeSet<>();
        /** The outermost method of each evaluation giving a partial key, with counts. */
        final Map<String, Integer> partialAt = new TreeMap<>();
        final Map<String, String> aliases = new TreeMap<>();
        /** Service key, as read -> the class names registered for it. */
        final Map<String, Set<String>> services = new TreeMap<>();
        /** The analyzed JAR. */
        Program program;
    }

    static Extraction extract(Path jar) {
        final Analyzer analyzer = new Analyzer();
        try (JarCache cache = new JarCache()) {
            analyzer.addJar(jar, cache);
            final List<Analyzer.MethodResult> results = analyzer.analyze();
            final Program program = new Program(results, analyzer.classInfos());
            final Extraction e = new Extraction();
            for (CallSite cs : program.calls) {
                if (cs.name().equals("put") && cs.descriptor().equals("(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;")
                        && program.isSubtype(cs.owner(), "java/security/Provider")) {
                    e.sinks++;
                    program.evalSink(cs, (k, where) -> {
                        if (k.contains(UNKNOWN)) {
                            e.partial.add(k);
                            e.partialAt.merge(where, 1, Integer::sum);
                        } else {
                            e.keys.add(k);
                        }
                    });
                }
            }
            e.aliases.putAll(program.aliases);
            e.services.putAll(program.services);
            e.program = program;
            return e;
        }
    }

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
    private record Context(String method, List<CallSite> callers) {}

    /** The analyzed JAR's call sites, indexed. */
    static final class Program {

        final List<CallSite> calls = new ArrayList<>();
        final Map<Integer, CallSite> creators = new HashMap<>();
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

        Program(List<Analyzer.MethodResult> results, Map<String, ClassInfo> classes) {
            this.classes = classes;
            for (Analyzer.MethodResult m : results) {
                for (CallSite cs : m.calls()) {
                    calls.add(cs);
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
                final Set<String> keys = eval(sink.args()[0], top, 0);
                final Set<String> values = eval(sink.args()[1], top, 0);
                final String debug = System.getProperty("research.bc.debug");
                if (debug != null && keys.stream().anyMatch(k -> k.toUpperCase(Locale.ROOT).contains(debug))) {
                    System.out.println("DEBUG " + keys + " -> " + values.stream().map(x -> x.replace(UNKNOWN, "?")).toList()
                            + " via " + chain.stream().map(CallSite::method).toList());
                }
                for (String k : keys) {
                    out.accept(k, method);
                    if (!k.startsWith("Alg.Alias.") && !k.contains(UNKNOWN) && !k.contains(" ")) {
                        for (String v : values) {
                            if (!v.contains(UNKNOWN)) {
                                services.computeIfAbsent(k, x -> new TreeSet<>()).add(v);
                            }
                        }
                    }
                    if (k.startsWith("Alg.Alias.") && !k.contains(UNKNOWN) && values.size() == 1
                            && !values.iterator().next().contains(UNKNOWN)) {
                        aliases.merge(k.toUpperCase(Locale.ROOT), values.iterator().next(),
                                (a, b) -> a.equals(b) ? a : a + "|" + b);
                    }
                }
            } catch (NeedsCaller nc) {
                if (nc.context != top || chain.size() >= MAX_DEPTH) {
                    out.accept(UNKNOWN, method + " (depth)");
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
            for (int o : v.origins()) {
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
                final Set<String> tail = cs.descriptor().startsWith("(C)") ? chars(cs.args()[0]) : eval(cs.args()[0], ctx, level);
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
                        .map(s -> s.contains(UNKNOWN) ? s : name.equals("toUpperCase") ? s.toUpperCase(Locale.ROOT)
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
            return v.consts().stream().map(c -> c instanceof Integer i ? String.valueOf((char) i.intValue()) : String.valueOf(c))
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
