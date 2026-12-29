package io.github.aloubyansky.cryptid.spec;

import java.io.IOException;
import java.io.InputStream;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonPropertyOrder;
import com.fasterxml.jackson.annotation.JsonValue;
import com.fasterxml.jackson.dataformat.yaml.YAMLMapper;

/**
 * Specifications of cryptographic APIs: for each API method, what a call contributes to the crypto
 * model. Detection records facts about calls to these APIs and the objects they create or
 * configure; model building applies the specs to those facts.
 *
 * <p>
 * The initial specs are exported from sonar-cryptography's Java detection rules (see {@code
 * docs/detection-redesign.md}); the file is {@code src/main/resources/crypto-api-specs.yaml}.
 *
 * @param specVersion the format version
 * @param source where the specs come from
 * @param apis one entry per API method, sorted by {@link ApiSpec#api()}
 * @param names tables translating the names of a vocabulary to the names the translators read, by
 *        table name, e.g. Bouncy Castle's signature aliases; see {@link Factory#names()}
 * @param registries tables of the same kind read from the analyzed code, by table name, e.g. the
 *        W3C XML Encryption URIs to JCA names from xmlsec's {@code JCEMapper}; see {@link Registry}
 */
@JsonInclude(JsonInclude.Include.NON_EMPTY)
@JsonPropertyOrder({ "specVersion", "source", "apis", "names", "registries" })
public record CryptoApiSpecs(int specVersion, Source source, List<ApiSpec> apis, Map<String, Map<String, String>> names,
        Map<String, Registry> registries) {

    /** Normalizes missing tables to empty maps; keeps tables and their entries sorted. */
    public CryptoApiSpecs {
        final Map<String, Map<String, String>> tables = new TreeMap<>();
        if (names != null) {
            names.forEach((table, entries) -> tables.put(table, sorted(entries)));
        }
        names = Collections.unmodifiableMap(tables);
        registries = registries == null ? Map.of() : Collections.unmodifiableMap(new TreeMap<>(registries));
    }

    /**
     * Specs with hand-maintained name tables only.
     *
     * @param specVersion the format version
     * @param source where the specs come from
     * @param apis one entry per API method
     * @param names the name tables
     */
    public CryptoApiSpecs(int specVersion, Source source, List<ApiSpec> apis, Map<String, Map<String, String>> names) {
        this(specVersion, source, apis, names, Map.of());
    }

    /**
     * A name table read from the analyzed code: the map a library registers its names in, and
     * the fields of the objects it registers under each name. Which map to read, and how its
     * entries become the names the translators read, are what the spec states; the entries are the
     * facts of the analyzed version, read from its bytecode wherever an analyzed artifact has the
     * class, never run.
     *
     * @param map the static field holding the map, {@code binary.Class.field}
     * @param name the field of the registered objects holding the translated name, {@code
     *     binary.Class.field}
     * @param keySize the field holding a key size in bits, or {@code null}
     * @param keySizeIn the algorithms whose translated names carry the key size, e.g. {@code AES}
     *        for {@code AES_128/CBC/ISO10126Padding}: the translators' name format
     * @param corrections names the registry doesn't state, by key, e.g. a mask generation
     *        function's digest the library sets in code; they replace the registry's
     */
    @JsonInclude(JsonInclude.Include.NON_EMPTY)
    @JsonPropertyOrder({ "map", "name", "keySize", "keySizeIn", "corrections" })
    public record Registry(String map, String name, String keySize, List<String> keySizeIn, Map<String, String> corrections) {

        /** Normalizes missing lists and maps to empty ones. */
        public Registry {
            keySizeIn = keySizeIn == null ? List.of() : List.copyOf(keySizeIn);
            corrections = corrections == null ? Map.of() : sorted(corrections);
        }
    }

    /**
     * Specs without name tables.
     *
     * @param specVersion the format version
     * @param source where the specs come from
     * @param apis one entry per API method
     */
    public CryptoApiSpecs(int specVersion, Source source, List<ApiSpec> apis) {
        this(specVersion, source, apis, Map.of());
    }

    /** The current format version. */
    public static final int VERSION = 1;

    /** In an API method's parameter list, {@code owner#name(...)}: any parameter types. */
    public static final String ANY_PARAMETERS = "...";

    /** The classpath resource holding the specs. */
    public static final String RESOURCE = "/crypto-api-specs.yaml";

    /**
     * Reads the specs shipped with the tool.
     *
     * @return the specs
     * @throws IOException if the resource is missing or can't be parsed
     */
    public static CryptoApiSpecs load() throws IOException {
        try (InputStream in = CryptoApiSpecs.class.getResourceAsStream(RESOURCE)) {
            if (in == null) {
                throw new IOException("Missing resource " + RESOURCE);
            }
            final CryptoApiSpecs specs = new YAMLMapper().readValue(in, CryptoApiSpecs.class);
            if (specs.specVersion() != VERSION) {
                throw new IOException(RESOURCE + " has format version " + specs.specVersion() + ", expected " + VERSION);
            }
            return specs;
        }
    }

    /**
     * Where specs come from.
     *
     * @param name the project the specs are derived from
     * @param version its version
     * @param license its license
     */
    @JsonPropertyOrder({ "name", "version", "license" })
    public record Source(String name, String version, String license) {
    }

    /**
     * What an object a specified API creates is, by the Java APIs' and CycloneDX's terms: with the
     * kind of the object it is given to or made by, it says what the link between them means.
     */
    public enum ObjectKind {
        /** Does cryptography itself, e.g. a cipher, a digest, a mode over an engine, a key derivation. */
        ALGORITHM,
        /** Makes other objects, e.g. a key pair generator: not an algorithm, though it's asked for by one's name. */
        FACTORY,
        /** A key, or several made at once. */
        KEY,
        /** Material that isn't a key, e.g. an initialization vector. */
        MATERIAL,
        /**
         * Describes another object, e.g. a curve, a padding, or the specification a key factory makes a
         * key from. It may hold material too, which {@link ApiSpec#material()} says.
         */
        PARAMETERS,
        /** A protocol, e.g. TLS. */
        PROTOCOL;

        /**
         * The kind as the specs write it.
         *
         * @return the name in lower case
         */
        @JsonValue
        public String value() {
            return name().toLowerCase(Locale.ROOT);
        }
    }

    /**
     * What calls to one API method contribute.
     *
     * @param api the method pattern: {@code owner#name(parameter types)}, with binary class names, or
     *        {@code owner#name(...)} for a method with any parameter types
     * @param subtypes whether calls on subtypes of the owner match too
     * @param library the API family, e.g. {@code Jca}, {@code Bc}, {@code SSL}
     * @param creates what the object the call creates is, or {@code null} if the call creates none,
     *        e.g. {@code init}: our own classification, from what the API is documented to return
     * @param context the kind of crypto object, and the default role of what the call contributes, as
     *        sonar-cryptography's translators need it; it doesn't say what the call creates
     * @param root whether a call reports a finding on its own; otherwise it only contributes to an
     *        object reported through another API
     * @param action what the call itself states, e.g. the algorithm a constructor implements
     * @param args what the arguments contribute, by position
     * @param next API methods called on the object this call creates that contribute to it, in
     *        the order sonar-cryptography's rules list them, which its translation depends on
     * @param nextRoles roles of those calls that differ from their own context
     * @param returnsReceiver whether the method's result stands for the object it is called on:
     *        calls on the result, and links to it, are that object's. A fluent setter returns the
     *        object itself, e.g. a builder's {@code setProvider}; a generator returns its product,
     *        which carries what the generator was given, e.g. {@code KeyGenerator#generateKey()}'s key,
     *        whose size is the generator's {@code init}. Calls on such a product are the generator's
     *        too, which holds while no spec is on the product's own methods. A product with a spec of
     *        its own needs none, e.g. {@code SecretKeyFactory#generateSecret}'s key, which links its
     *        key spec; one of several keys, e.g. {@code KeyPair#getPublic()}, will need a field of its
     *        own, as the generator's keys are all of them
     * @param model the name of a model node of cryptid's own the call's action is, or its
     *        arguments' values name, instead of the node sonar-cryptography's translators would make
     *        of it, for algorithms they don't model, e.g. {@code Argon2}, or name differently, e.g.
     *        {@code DRBG} for a random generator, named by {@code SecureRandom.getInstance}'s argument
     * @param keys the keys the object the call creates gives, as CycloneDX's material types, for
     *        an object whose context doesn't say, e.g. {@code [public-key, private-key]} for a key
     *        pair generator, whose {@code KeyContext} makes one untyped key; empty if the context says
     * @param material the CycloneDX material type the object the call creates is, e.g. {@code
     *     initialization-vector} for {@code IvParameterSpec}: reported where the call is, for the
     *        algorithm the object is given to, also where no argument says more, e.g. its length; or
     *        {@code key-store}, for no algorithm, which CycloneDX has no type for: its {@code other}, of
     *        the format an argument names, reported where that is chosen; one of {@link
     *        #MATERIAL_TYPES}, or {@code null}
     * @param correction for an entry exported from sonar-cryptography's rules and changed since,
     *        why it differs from what the rules say, e.g. a length in bytes the rule reads as bits
     */
    @JsonInclude(JsonInclude.Include.NON_EMPTY)
    @JsonPropertyOrder({ "api", "subtypes", "library", "creates", "context", "root", "action", "args", "next", "nextRoles",
            "returnsReceiver",
            "model", "keys", "material", "correction" })
    public record ApiSpec(
            String api,
            boolean subtypes,
            String library,
            ObjectKind creates,
            Context context,
            boolean root,
            Factory action,
            List<Arg> args,
            List<String> next,
            List<Role> nextRoles,
            @JsonInclude(JsonInclude.Include.NON_DEFAULT) boolean returnsReceiver,
            String model,
            List<String> keys,
            String material,
            String correction) {

        /** Normalizes missing lists, which the YAML leaves out when empty, to empty lists. */
        public ApiSpec {
            args = args == null ? List.of() : List.copyOf(args);
            next = next == null ? List.of() : List.copyOf(next);
            nextRoles = nextRoles == null ? List.of() : List.copyOf(nextRoles);
            keys = keys == null ? List.of() : List.copyOf(keys);
            for (String key : keys) {
                if (!KEY_TYPES.contains(key)) {
                    throw new IllegalArgumentException(api + ": keys can be " + KEY_TYPES + ", not " + key);
                }
            }
            if (material != null && !MATERIAL_TYPES.contains(material)) {
                throw new IllegalArgumentException(api + ": material can be " + MATERIAL_TYPES + ", not " + material);
            }
        }

        /** The material types {@link #material()} can name. */
        public static final List<String> MATERIAL_TYPES = List.of("initialization-vector", "key-store");

        /** The key types {@link #keys()} can name. */
        public static final List<String> KEY_TYPES = List.of("public-key", "private-key", "secret-key");

        /**
         * A spec of a method that doesn't return its receiver, modeled by sonar-cryptography's
         * translators, as every spec exported from its rules is.
         *
         * @param api the method pattern
         * @param subtypes whether calls on subtypes of the owner match too
         * @param library the API family
         * @param context the kind of crypto object
         * @param root whether a call reports a finding on its own
         * @param action what the call itself states, or {@code null}
         * @param args what the arguments contribute
         * @param next API methods called on the created object that contribute to it
         * @param nextRoles roles of those calls that differ from their own context
         * @see #ApiSpec(String, boolean, String, ObjectKind, Context, boolean, Factory, List, List, List, boolean, String,
         *      List, String,
         *      String)
         */
        public ApiSpec(String api, boolean subtypes, String library, Context context, boolean root, Factory action,
                List<Arg> args, List<String> next, List<Role> nextRoles) {
            this(api, subtypes, library, null, context, root, action, args, next, nextRoles, false, null, List.of(), null,
                    null);
        }
    }

    /**
     * A crypto object kind with an optional sub-kind and properties, as sonar-cryptography's
     * detection contexts.
     *
     * @param type the context type, e.g. {@code CipherContext}
     * @param kind the sub-kind, e.g. {@code EC} for a key context
     * @param properties further properties, e.g. {@code kind: MGF1}
     */
    @JsonInclude(JsonInclude.Include.NON_EMPTY)
    @JsonPropertyOrder({ "type", "kind", "properties" })
    public record Context(String type, String kind, Map<String, String> properties) {

        /** Normalizes missing properties to an empty map; keeps keys sorted. */
        public Context {
            properties = sorted(properties);
        }
    }

    /**
     * A sonar-cryptography value or action factory with its configuration.
     *
     * @param factory the factory class's simple name, or {@code lambda} for a rule-specific function
     * @param config the factory's configuration fields, e.g. {@code value: AESEngine}
     * @param result for a rule-specific function, what it produces, e.g. {@code Mode GCM}
     * @param names for a value, the table of {@link CryptoApiSpecs#names()} its constants are
     *        translated with before the factory sees them; constants not in the table are dropped, as
     *        not names of the vocabulary
     * @param aliases for a value, the table of {@link CryptoApiSpecs#names()} with other names for
     *        the names the translators read, e.g. Bouncy Castle's {@code SHA256WITHRSAENCRYPTION} for
     *        {@code SHA256withRSA}; looked up ignoring case, with keys in upper case, and constants not
     *        in the table are kept as they are
     * @param registered for a value, the JCA service type, e.g. {@code Signature}, whose names the
     *        providers of the analyzed artifacts and the JDK register: a name the translators don't
     *        read is replaced by another name of its service they do, e.g. Bouncy Castle's {@code
     *     SHA256withRSAandMGF1} by {@code SHA256WITHRSASSA-PSS}, an alias it registers for the same
     *        service
     */
    @JsonInclude(JsonInclude.Include.NON_EMPTY)
    @JsonPropertyOrder({ "factory", "config", "result", "names", "aliases", "registered" })
    public record Factory(String factory, Map<String, String> config, String result, String names, String aliases,
            String registered) {

        /** Normalizes missing configuration to an empty map; keeps keys sorted. */
        public Factory {
            config = sorted(config);
        }

        /**
         * A factory reading constants as they are.
         *
         * @param factory the factory class's simple name, or {@code lambda}
         * @param config the factory's configuration fields
         * @param result for a rule-specific function, what it produces
         */
        public Factory(String factory, Map<String, String> config, String result) {
            this(factory, config, result, null, null, null);
        }
    }

    /**
     * What an argument contributes.
     *
     * @param index the parameter position
     * @param type the parameter type
     * @param value the factory turning the argument's constant values into a property, if any
     * @param movedUnder for a value, the parameter position of the child it belongs to instead
     * @param link whether the argument is an object to link, as created by other API methods
     * @param roles roles of linked objects that differ from their own context
     */
    @JsonInclude(JsonInclude.Include.NON_EMPTY)
    @JsonPropertyOrder({ "index", "type", "value", "movedUnder", "link", "roles" })
    public record Arg(int index, String type, Factory value, Integer movedUnder,
            @JsonInclude(JsonInclude.Include.NON_DEFAULT) boolean link, List<Role> roles) {

        /** Normalizes missing roles to an empty list. */
        public Arg {
            roles = roles == null ? List.of() : List.copyOf(roles);
        }
    }

    /**
     * The role objects linked through an argument or next call play, where it differs from the
     * context of the API method that created them, e.g. a digest used as MGF1.
     *
     * @param when the parent's own context this role applies under, or {@code null} for always:
     *        some wrappers pass their role on, e.g. an encoding used by a signer makes its engine a
     *        signature engine
     * @param api the API method creating the linked object this role is for, or {@code null} for
     *        any linked object
     * @param context the linked object's context in this role
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    @JsonPropertyOrder({ "when", "api", "context" })
    public record Role(Context when, String api, Context context) {
    }

    /** An unmodifiable copy iterating in key order, so the YAML is the same in every run. */
    private static Map<String, String> sorted(Map<String, String> map) {
        return map == null || map.isEmpty() ? Map.of() : Collections.unmodifiableMap(new TreeMap<>(map));
    }
}
