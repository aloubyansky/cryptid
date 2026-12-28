package io.github.aloubyansky.cryptid.spec;

import java.lang.constant.ClassDesc;
import java.lang.constant.MethodTypeDesc;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import io.github.aloubyansky.cryptid.bytecode.StaticField;
import io.github.aloubyansky.cryptid.program.CalledMethod;
import io.github.aloubyansky.cryptid.program.Types;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.ApiSpec;

/**
 * The crypto API specs indexed for matching call sites, the way sonar-cryptography's {@code
 * MethodMatcher} matches: by method name, then the owner (the call's owner for exact specs, or one
 * of its supertypes), then the parameters. The index is by name, then owner: a call whose name no
 * spec has costs one lookup, and one with a name looks up its owner and supertypes, rather than
 * trying every spec of the name, which for constructors are hundreds. A class-typed parameter matches when the spec's type is
 * the call's parameter type or one of its supertypes, since an API may have narrowed a parameter
 * since the spec was written, e.g. Bouncy Castle's {@code ShortenedDigest(ExtendedDigest, int)}
 * for a spec of {@code (Digest, int)}. Primitive and array parameters must be equal. A spec with
 * {@link CryptoApiSpecs#ANY_PARAMETERS} accepts any parameters.
 *
 * <p>
 * Of the specs accepting a call, the most specific says what it is: a type's over its supertype's,
 * and one for the call's signature over the type's for any. Bouncy Castle's {@code CAST6Engine}
 * extends {@code CAST5Engine}, but creating one doesn't use CAST5.
 *
 * <p>
 * Immutable and thread-safe once built.
 */
public final class CryptoApiMatcher {

    /**
     * A spec split for matching.
     *
     * @param owner the type declaring the method, as in the specs
     * @param parameters the parameter types, or {@code null} for any
     * @param spec the spec
     * @param order the spec's position in {@link ApiSpec#api()} order
     */
    private record Entry(String owner, List<String> parameters, ApiSpec spec, int order) {

        /** Whether this spec says more about a call both accept than another. */
        boolean isMoreSpecificThan(Entry other, Types types) {
            return owner.equals(other.owner) ? parameters != null && other.parameters == null
                    : types.supertypeNames(owner.replace('.', '/')).contains(other.owner);
        }
    }

    /** method name -> owner type, as in the specs -> specs, in api order. */
    private final Map<String, Map<String, List<Entry>>> byName = new HashMap<>();
    private final Map<String, Map<String, String>> names;
    private final Map<String, CryptoApiSpecs.Registry> registries;
    private final int size;

    /**
     * Indexes specs.
     *
     * @param specs the specs
     * @throws IllegalArgumentException if a value names a table the specs don't have
     */
    public CryptoApiMatcher(CryptoApiSpecs specs) {
        this.names = specs.names();
        this.registries = specs.registries();
        final List<ApiSpec> ordered = new ArrayList<>(specs.apis());
        ordered.sort(Comparator.comparing(ApiSpec::api));
        int order = 0;
        for (ApiSpec spec : ordered) {
            for (CryptoApiSpecs.Arg arg : spec.args()) {
                if (arg.value() == null) {
                    continue;
                }
                for (String table : new String[] { arg.value().names(), arg.value().aliases() }) {
                    if (table != null && !names.containsKey(table)
                            && (table == arg.value().aliases() || !registries.containsKey(table))) {
                        throw new IllegalArgumentException(spec.api() + " names the missing table " + table);
                    }
                }
                // aliases are looked up in upper case
                final String aliases = arg.value().aliases();
                if (aliases != null
                        && names.get(aliases).keySet().stream().anyMatch(k -> !k.equals(k.toUpperCase(Locale.ROOT)))) {
                    throw new IllegalArgumentException("Alias table " + aliases + " has keys not in upper case");
                }
            }
            final String api = spec.api();
            final int hash = api.indexOf('#');
            final int paren = api.indexOf('(', hash);
            final String name = api.substring(hash + 1, paren);
            final String params = api.substring(paren + 1, api.length() - 1);
            final List<String> types = params.equals(CryptoApiSpecs.ANY_PARAMETERS) ? null
                    : params.isEmpty() ? List.of() : List.of(params.split(", "));
            final String owner = api.substring(0, hash);
            byName.computeIfAbsent(name, k -> new HashMap<>()).computeIfAbsent(owner, k -> new ArrayList<>(1))
                    .add(new Entry(owner, types, spec, order++));
        }
        this.size = order;
    }

    /**
     * The number of specs.
     *
     * @return the number
     */
    public int size() {
        return size;
    }

    /**
     * The registries the specs read names from.
     *
     * @return the registries, by table name
     */
    public Map<String, CryptoApiSpecs.Registry> registries() {
        return registries;
    }

    /**
     * Translates a constant with a value's name table.
     *
     * @param value the value's factory spec
     * @param constant the argument's constant
     * @return the constant, translated if the value names a table; {@code null} for an empty
     *         string, which names nothing (xmlsec's {@code JCEMapper} registers digests with {@code ""}
     *         as their key algorithm), and for {@link CryptoApiSpecs.Factory#names()}, if it isn't in
     *         the table
     */
    public Object name(CryptoApiSpecs.Factory value, Object constant) {
        return name(value, constant, RegistryNames.NONE);
    }

    /**
     * Translates a constant with a value's name table, or with the names of its registry as read
     * from the analyzed code.
     *
     * @param value the value's factory spec
     * @param constant the argument's constant
     * @param registries the registries' names, as the JAR detected in sees the analyzed classes
     * @return as {@link #name(CryptoApiSpecs.Factory, Object)}; {@code null} for a registry name
     *         that the registry, if it was read, doesn't have
     */
    public Object name(CryptoApiSpecs.Factory value, Object constant, RegistryNames registries) {
        if ("".equals(constant)) {
            return null;
        }
        if (constant instanceof StaticField f) {
            // a library's field, e.g. FipsAES.KW: by its qualified name in a names table, else as
            // the bare name factories have always been given
            if (value.names() != null && !this.registries.containsKey(value.names())) {
                final Map<String, String> table = names.get(value.names());
                final String named = table == null ? null : table.get(f.qualified());
                if (named != null) {
                    return named;
                }
            }
            return name(value, f.name(), registries);
        }
        if (value.names() != null && this.registries.containsKey(value.names())) {
            return registries.table(value.names()).get(String.valueOf(constant));
        }
        if (value.names() != null) {
            final Map<String, String> table = names.get(value.names());
            // a registry's names are read from the analyzed code, by the detection of a JAR
            return table == null ? null : table.get(String.valueOf(constant));
        }
        if (value.aliases() != null) {
            final String name = names.get(value.aliases()).get(String.valueOf(constant).toUpperCase(Locale.ROOT));
            return name == null ? constant : name;
        }
        return constant;
    }

    /**
     * Returns the most specific specs a call matches: one, unless its type has several specified
     * supertypes of which none is another's, e.g. Bouncy Castle's {@code CFBBlockCipher}, both a
     * {@code BlockCipher} and a {@code StreamCipher}.
     *
     * @param cs the call site
     * @param types the class hierarchy
     * @return the matching specs, in {@link ApiSpec#api()} order; empty if none
     */
    public List<ApiSpec> match(CalledMethod cs, Types types) {
        final Map<String, List<Entry>> byOwner = byName.get(cs.name());
        if (byOwner == null) {
            return List.of();
        }
        List<ClassDesc> params = null;
        List<Entry> found = null;
        // the call's owner is among its supertypes: exact specs match it, subtype specs it and its subtypes
        for (String supertype : types.supertypeNames(cs.owner())) {
            final List<Entry> entries = byOwner.get(supertype);
            if (entries == null) {
                continue;
            }
            final boolean own = isOwner(supertype, cs.owner());
            for (Entry e : entries) {
                if (!own && !e.spec().subtypes()) {
                    continue;
                }
                if (params == null) {
                    params = MethodTypeDesc.ofDescriptor(cs.descriptor()).parameterList();
                }
                if (parametersMatch(e.parameters(), params, types)) {
                    if (found == null) {
                        found = new ArrayList<>(2);
                    }
                    found.add(e);
                }
            }
        }
        if (found == null) {
            return List.of();
        }
        if (found.size() > 1) {
            final List<Entry> all = List.copyOf(found);
            found.removeIf(e -> all.stream().anyMatch(o -> o != e && o.isMoreSpecificThan(e, types)));
            found.sort(Comparator.comparingInt(Entry::order));
        }
        final List<ApiSpec> result = new ArrayList<>(found.size());
        for (Entry e : found) {
            result.add(e.spec());
        }
        return result;
    }

    /** Whether a type name as in the specs, {@code a.b.C}, is an internal name, {@code a/b/C}, without converting either. */
    private static boolean isOwner(String name, String internalName) {
        if (name.length() != internalName.length()) {
            return false;
        }
        for (int i = 0; i < name.length(); i++) {
            final char c = name.charAt(i);
            final char d = internalName.charAt(i);
            if (c != d && !(c == '.' && d == '/')) {
                return false;
            }
        }
        return true;
    }

    private static boolean parametersMatch(List<String> expected, List<ClassDesc> actual, Types types) {
        if (expected == null) {
            return true;
        }
        if (expected.size() != actual.size()) {
            return false;
        }
        for (int i = 0; i < expected.size(); i++) {
            final ClassDesc d = actual.get(i);
            final String name = typeName(d);
            if (name.equals(expected.get(i))) {
                continue;
            }
            if (d.isPrimitive() || d.isArray() || !types.supertypeNames(name.replace('.', '/')).contains(expected.get(i))) {
                return false;
            }
        }
        return true;
    }

    /**
     * The parameter types of a method descriptor, written as in the specs.
     *
     * @param descriptor the descriptor, e.g. {@code (I[BLjava/lang/String;)V}
     * @return e.g. {@code int, byte[], java.lang.String}
     */
    static String parameters(String descriptor) {
        final StringBuilder sb = new StringBuilder();
        for (ClassDesc p : MethodTypeDesc.ofDescriptor(descriptor).parameterList()) {
            if (!sb.isEmpty()) {
                sb.append(", ");
            }
            sb.append(typeName(p));
        }
        return sb.toString();
    }

    private static String typeName(ClassDesc d) {
        if (d.isArray()) {
            return typeName(d.componentType()) + "[]";
        }
        if (d.isPrimitive()) {
            return d.displayName();
        }
        final String desc = d.descriptorString();
        return desc.substring(1, desc.length() - 1).replace('/', '.');
    }
}
