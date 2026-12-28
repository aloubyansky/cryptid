package io.github.aloubyansky.cryptid.jca;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * The names JCA services are registered under, by the providers' registrations read from bytecode
 * ({@link ProviderRegistrations}): for a name, the other names of the service it stands for. A
 * name the translators don't read can so be replaced by one they do, e.g. Bouncy Castle's {@code
 * SHA256withRSAandMGF1}, the service {@code SHA256WITHRSAANDMGF1}, by {@code
 * SHA256WITHRSASSA-PSS}, an alias Bouncy Castle registers for it. Discovered, where a table kept by
 * hand had these names.
 */
public final class ServiceNames {

    private static final String ALIAS = "ALG.ALIAS.";

    /** No registrations: no name has other names. */
    public static final ServiceNames NONE = new ServiceNames(List.of());

    /** Type and service name, upper case -> the service's names: its own, then its aliases. */
    private final Map<String, List<String>> byService = new HashMap<>();
    /** Type and name, upper case -> the services, type and name in upper case, it is registered for. */
    private final Map<String, Set<String>> byName = new HashMap<>();

    /** Name, upper case -> the types, upper case, it is registered for, as a service or an alias. */
    private final Map<String, Set<String>> typesByName = new HashMap<>();

    /**
     * Indexes the names of providers' services.
     *
     * @param providers the providers' registrations, e.g. the JDK's first, then the analyzed artifacts'
     */
    public ServiceNames(List<ProviderRegistrations.Registrations> providers) {
        for (ProviderRegistrations.Registrations r : providers) {
            for (String key : r.services().keySet()) {
                final String service = key.toUpperCase(Locale.ROOT);
                add(byService.computeIfAbsent(service, k -> new ArrayList<>()), key.substring(key.indexOf('.') + 1));
                byName.computeIfAbsent(service, k -> new LinkedHashSet<>()).add(service);
            }
            // of the keys, as a service whose class isn't known has a name all the same
            for (String key : r.keys()) {
                final String k = key.toUpperCase(Locale.ROOT);
                final int type = k.startsWith(ALIAS) ? ALIAS.length() : 0;
                final int dot = k.indexOf('.', type);
                if (dot > 0) {
                    typesByName.computeIfAbsent(k.substring(dot + 1), n -> new HashSet<>(4)).add(k.substring(type, dot));
                }
            }
        }
        for (ProviderRegistrations.Registrations r : providers) {
            for (Map.Entry<String, String> a : r.aliases().entrySet()) {
                // ALG.ALIAS.<TYPE>.<NAME>, the type without dots
                final String typeAndName = a.getKey().substring(ALIAS.length());
                final int dot = typeAndName.indexOf('.');
                if (dot < 0) {
                    continue;
                }
                final String type = typeAndName.substring(0, dot);
                final String name = typeAndName.substring(dot + 1);
                final String target = resolve(r, type, a.getValue());
                if (target == null || name.isEmpty() || Character.isDigit(name.charAt(0)) || name.startsWith("OID.")) {
                    // an OID isn't a name a translator reads
                    continue;
                }
                final String service = (type + "." + target).toUpperCase(Locale.ROOT);
                final List<String> names = byService.get(service);
                if (names != null) {
                    add(names, name);
                    byName.computeIfAbsent(typeAndName, k -> new LinkedHashSet<>()).add(service);
                }
            }
        }
    }

    /**
     * The other names of the service a name is registered for.
     *
     * @param type the service type, e.g. {@code Signature}
     * @param name the name, a service's or an alias, in any case
     * @return the service's own name, then its aliases, without OIDs; empty if no provider
     *         registers the name, or registers it for different services
     */
    public List<String> of(String type, String name) {
        final Set<String> services = byName.get((type + "." + name).toUpperCase(Locale.ROOT));
        return services == null || services.size() != 1 ? List.of() : byService.get(services.iterator().next());
    }

    /**
     * Whether a name is registered, but only for services of other types.
     *
     * @param type the service type, e.g. {@code Mac}
     * @param name the name, in any case; of a transformation, e.g. {@code AES/CBC/PKCS5Padding}, its
     *        algorithm is a {@code Cipher}'s, where the whole isn't registered
     * @return {@code true} if the service rejects it; {@code false} for a name no provider registers
     */
    public boolean rejects(String type, String name) {
        final String n = name.toUpperCase(Locale.ROOT);
        final String t = type.toUpperCase(Locale.ROOT);
        if (n.equals("DEFAULT")) {
            // a provider's choice, which any service may have, e.g. the JDK's SSLContext and Bouncy Castle
            // FIPS's SecureRandom: registered for one, it doesn't say another has none
            return false;
        }
        final Set<String> types = typesByName.get(n);
        if (types != null) {
            return !types.contains(t);
        }
        final int slash = n.indexOf('/');
        if (slash < 0) {
            return false;
        }
        final Set<String> algorithm = typesByName.get(n.substring(0, slash));
        return algorithm != null && algorithm.contains("CIPHER") != t.equals("CIPHER");
    }

    /** The name an alias stands for, through the provider's aliases; {@code null} if it may be several. */
    private static String resolve(ProviderRegistrations.Registrations r, String type, String name) {
        String n = name;
        for (int i = 0; i < 8; i++) {
            if (n.contains("|")) {
                return null;
            }
            final String target = r.aliases().get(("ALG.ALIAS." + type + "." + n).toUpperCase(Locale.ROOT));
            if (target == null || target.equalsIgnoreCase(n)) {
                break;
            }
            n = target;
        }
        return n;
    }

    /** Adds a name unless the list has it in another case: the JCA looks names up ignoring case. */
    private static void add(List<String> names, String name) {
        if (names.stream().noneMatch(name::equalsIgnoreCase)) {
            names.add(name);
        }
    }
}
