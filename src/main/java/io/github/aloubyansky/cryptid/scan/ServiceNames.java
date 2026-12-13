package io.github.aloubyansky.cryptid.scan;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import io.github.aloubyansky.cryptid.bytecode.ProviderRegistrations;

/**
 * The names JCA services are registered under, by the providers' registrations read from bytecode
 * ({@link ProviderRegistrations}): for a name, the other names of the service it stands for. A
 * name the translators don't read can so be replaced by one they do, e.g. Bouncy Castle's {@code
 * SHA256withRSAandMGF1}, the service {@code SHA256WITHRSAANDMGF1}, by {@code
 * SHA256WITHRSASSA-PSS}, an alias Bouncy Castle registers for it. Discovered, where a table kept by
 * hand had these names.
 */
public final class ServiceNames {

    /** No registrations: no name has other names. */
    public static final ServiceNames NONE = new ServiceNames(List.of());

    /** Type and service name, upper case -> the service's names: its own, then its aliases. */
    private final Map<String, List<String>> byService = new HashMap<>();
    /** Type and name, upper case -> the services, type and name in upper case, it is registered for. */
    private final Map<String, Set<String>> byName = new HashMap<>();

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
        }
        for (ProviderRegistrations.Registrations r : providers) {
            for (Map.Entry<String, String> a : r.aliases().entrySet()) {
                // ALG.ALIAS.<TYPE>.<NAME>, the type without dots
                final String typeAndName = a.getKey().substring("ALG.ALIAS.".length());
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
