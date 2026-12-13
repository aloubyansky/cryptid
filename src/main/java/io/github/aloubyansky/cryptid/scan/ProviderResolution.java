package io.github.aloubyansky.cryptid.scan;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Function;

import io.github.aloubyansky.cryptid.AssetOccurrence;
import io.github.aloubyansky.cryptid.CodeLocation;
import io.github.aloubyansky.cryptid.bytecode.Hierarchy;
import io.github.aloubyansky.cryptid.bytecode.ProviderRegistrations;
import io.github.aloubyansky.cryptid.detection.JcaUse;

/**
 * Which of the analyzed providers' classes serve the reached JCA uses (roadmap 3b, approach 5): a
 * use's name looked up in the registrations of the providers that may serve it, read from their
 * JARs, never run.
 *
 * <p>
 * The providers that may serve a use, as decided on 2026-11-29: the one an explicit provider
 * argument names; otherwise, where the order the reached code sets up isn't known, every provider
 * registering the name. This first cut doesn't read the order yet: a use without a provider
 * argument, or with a {@code Provider} object, may be served by every analyzed provider registering
 * its name, and a provider name of the JDK's rules the analyzed providers out.
 *
 * <p>
 * Names are looked up as the JCA does: without regard to case, through the provider's aliases,
 * and for a {@code Cipher} through the forms of its transformation the JCA tries, {@code
 * AES/GCM/NoPadding}, {@code AES/GCM}, {@code AES//NoPadding}, {@code AES}.
 */
public final class ProviderResolution {

    /**
     * What resolving gives.
     *
     * @param served the classes serving reached uses, binary names
     * @param uses the uses
     * @param reached the uses reached
     * @param names the names of reached uses an analyzed provider may serve
     * @param resolved the names among them a registration was found for
     * @param unresolved the names no registration was found for, by service type
     * @param providers the provider artifacts read, with the services each registers
     * @param jdkFirst whether the JDK's providers served first
     * @param servedByJdk the names of reached uses the JDK's providers serve, then
     */
    public record Result(Set<String> served, int uses, int reached, int names, int resolved,
            Map<String, Set<String>> unresolved, Map<String, Integer> providers, boolean jdkFirst, int servedByJdk) {
    }

    private ProviderResolution() {
    }

    /**
     * Resolves the reached uses to the analyzed providers' classes serving them.
     *
     * @param uses the uses detected in all artifacts
     * @param classes the classes whose registration is asked about, binary names
     * @param reach a use's reachability, by its location
     * @param hierarchy the class table, for the artifacts containing those classes
     * @param jars an artifact's JAR, by artifact path
     * @param registrations reads a JAR's registrations, e.g. from a cache
     * @param jdkProviderNames the names of the JDK's providers, which an explicit provider argument
     *        may give
     * @param jdk the JDK's providers' registrations, in their order, if they serve first: where the
     *        reached code appends providers only; {@code null} if the order isn't known, e.g. where it
     *        inserts one
     * @return the classes serving reached uses
     */
    public static Result resolve(List<JcaUse> uses, Set<String> classes, Function<CodeLocation, AssetOccurrence.Reach> reach,
            Hierarchy hierarchy, Function<String, Path> jars, Function<Path, ProviderRegistrations.Registrations> registrations,
            Set<String> jdkProviderNames, List<ProviderRegistrations.Registrations> jdk) {
        // the provider artifacts: those containing the classes asked about
        final Map<String, ProviderRegistrations.Registrations> tables = new LinkedHashMap<>();
        for (String c : new TreeSet<>(classes)) {
            for (String artifact : hierarchy.artifacts(c.replace('.', '/'))) {
                final Path jar = jars.apply(artifact);
                if (jar != null && !tables.containsKey(artifact)) {
                    tables.put(artifact, registrations.apply(jar));
                }
            }
        }
        final Set<String> jdkNames = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
        jdkNames.addAll(jdkProviderNames);
        final Set<String> served = new TreeSet<>();
        final Map<String, Set<String>> unresolved = new TreeMap<>();
        int reached = 0;
        int names = 0;
        int resolved = 0;
        int servedByJdk = 0;
        for (JcaUse use : uses) {
            if (reach.apply(use.at()).reachability() != AssetOccurrence.Reachability.REACHED) {
                continue;
            }
            reached++;
            if (!use.providers().isEmpty() && !use.providers().contains("?") && jdkNames.containsAll(use.providers())) {
                // only the JDK's providers may serve it
                continue;
            }
            for (String name : use.names()) {
                // without a provider argument, in an order the JDK's providers come first in: theirs
                if (jdk != null && use.providers().isEmpty()
                        && jdk.stream().anyMatch(r -> !lookup(r, use.type(), name).isEmpty())) {
                    servedByJdk++;
                    continue;
                }
                names++;
                final List<String> found = new ArrayList<>();
                for (ProviderRegistrations.Registrations r : tables.values()) {
                    found.addAll(lookup(r, use.type(), name));
                }
                if (found.isEmpty()) {
                    unresolved.computeIfAbsent(use.type(), k -> new TreeSet<>()).add(name);
                } else {
                    resolved++;
                    served.addAll(found);
                }
            }
        }
        final Map<String, Integer> providers = new LinkedHashMap<>();
        tables.forEach((a, r) -> providers.put(a, r.services().size()));
        return new Result(served, uses.size(), reached, names, resolved, unresolved, providers, jdk != null, servedByJdk);
    }

    /** The classes a provider registers for a name of a service type, as the JCA looks it up. */
    static List<String> lookup(ProviderRegistrations.Registrations r, String type, String name) {
        final Map<String, Set<String>> services = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        services.putAll(r.services());
        final List<String> result = new ArrayList<>();
        for (String form : forms(type, name)) {
            String n = form;
            // through aliases, as far as they go
            for (int i = 0; i < 8; i++) {
                final String target = r.aliases().get(("Alg.Alias." + type + "." + n).toUpperCase(Locale.ROOT));
                if (target == null || target.contains("|") || target.equalsIgnoreCase(n)) {
                    break;
                }
                n = target;
            }
            final Set<String> classes = services.get(type + "." + n);
            if (classes != null) {
                result.addAll(classes);
                break;
            }
        }
        return result;
    }

    /** The names the JCA tries for a use: a {@code Cipher}'s transformation in its forms. */
    static List<String> forms(String type, String name) {
        if (!type.equals("Cipher")) {
            return List.of(name);
        }
        final String[] parts = name.split("/", -1);
        if (parts.length != 3) {
            return List.of(name);
        }
        return List.of(name, parts[0] + "/" + parts[1], parts[0] + "//" + parts[2], parts[0]);
    }
}
