package io.github.aloubyansky.cryptid.jca;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;
import java.util.function.Supplier;

import org.jboss.logging.Logger;

import io.github.aloubyansky.cryptid.AssetOccurrence;
import io.github.aloubyansky.cryptid.program.Program;
import io.github.aloubyansky.cryptid.reach.ProgramReach;
import io.github.aloubyansky.cryptid.util.Parallel;

/**
 * The security providers of a program, its artifacts' and the running JDK's: the names they
 * register services by, and which of their classes serve the uses that are reached. Each JAR's
 * registrations, and the JDK's, are read once, when first asked for.
 *
 * <p>
 * Thread-safe.
 */
public final class Providers {

    private static final Logger log = Logger.getLogger(Providers.class);

    private final Program program;
    private final Function<Path, ProviderRegistrations.Registrations> reader;
    private final Supplier<List<ProviderRegistrations.Registrations>> jdkReader;
    private final Map<Path, ProviderRegistrations.Registrations> byJar = new ConcurrentHashMap<>();
    private List<ProviderRegistrations.Registrations> jdk;

    /**
     * The providers of a program.
     *
     * @param program the program, open for as long as the providers are asked
     * @param reader reads a JAR's registrations, e.g. from a cache
     * @param jdkReader reads the running JDK's providers' registrations, in the providers' order
     */
    public Providers(Program program, Function<Path, ProviderRegistrations.Registrations> reader,
            Supplier<List<ProviderRegistrations.Registrations>> jdkReader) {
        this.program = program;
        this.reader = reader;
        this.jdkReader = jdkReader;
    }

    private ProviderRegistrations.Registrations registrations(Path jar) {
        return byJar.computeIfAbsent(jar, reader);
    }

    private synchronized List<ProviderRegistrations.Registrations> jdk() {
        if (jdk == null) {
            jdk = jdkReader.get();
        }
        return jdk;
    }

    /**
     * The names of JCA services, as the JDK's providers and those in the analyzed artifacts, any
     * {@code java.security.Provider} subclass's, register them: for a name the translators don't
     * read, another name of its service they do.
     *
     * @param parallel reads the artifacts' registrations
     * @return the names
     * @throws IOException if they can't be read
     */
    public ServiceNames names(Parallel parallel) throws IOException {
        final long t0 = System.currentTimeMillis();
        // the JDK's read while the artifacts' are
        final CompletableFuture<List<ProviderRegistrations.Registrations>> jdks = CompletableFuture.supplyAsync(this::jdk);
        final List<Path> jars = program.classes().artifactsWithSubtypes("java/security/Provider").stream()
                .map(path -> program.artifact(path).jar()).toList();
        final List<ProviderRegistrations.Registrations> artifacts = parallel.apply(jars, j -> {
            final long t = System.currentTimeMillis();
            final ProviderRegistrations.Registrations r = registrations(j);
            log.debugf("Registrations of %s: %d services, %d aliases, in %d ms", j.getFileName(), r.services().size(),
                    r.aliases().size(), System.currentTimeMillis() - t);
            return r;
        }, "Read registrations of");
        final List<ProviderRegistrations.Registrations> all = new ArrayList<>(jdks.join());
        all.addAll(artifacts);
        log.infof("Names of JCA services: the JDK's providers' and those of %d artifacts with providers, read in %d ms",
                jars.size(), System.currentTimeMillis() - t0);
        return new ServiceNames(all);
    }

    /**
     * Provider resolution: which classes of analyzed providers the reached uses resolve to.
     *
     * @param uses the uses detected in all artifacts
     * @param installs the methods installing providers, in all artifacts
     * @param asked the class of each occurrence that only a JDK callback on it reads, binary names
     * @param reach what is reached
     * @return the classes serving reached uses; unknown if reachability is, or if nothing is asked
     */
    public Served resolve(List<JcaUse> uses, List<ProviderInstall> installs, Collection<String> asked, ProgramReach reach) {
        if (asked.isEmpty() || !reach.isKnown()) {
            return Served.UNKNOWN;
        }
        final long t0 = System.currentTimeMillis();
        // the order providers serve in: the JDK's first, unless reached code inserts one, e.g. before them
        final List<ProviderInstall> reached = installs.stream()
                .filter(i -> reach.at(i.at()).reachability() == AssetOccurrence.Reachability.REACHED)
                .toList();
        final boolean inserts = reached.stream().anyMatch(ProviderInstall::inserts);
        final ProviderResolution.Result r = ProviderResolution.resolve(uses, new TreeSet<>(asked), reach::at,
                program.classes(), path -> program.artifact(path).jar(), this::registrations, jdkProviderNames(),
                inserts ? null : jdk());
        log.infof("Provider order: %s (%d of %d provider installs reached, %d inserting)",
                inserts ? "not known, any provider registering a name may serve it" : "the JDK's providers first",
                reached.size(), installs.size(), reached.stream().filter(ProviderInstall::inserts).count());
        log.infof("Provider resolution: %d of %d JCA uses reached, %d names served by the JDK's providers, %d of the other %d"
                + " resolved to registrations of %s; %d of %d occurrences in providers' classes kept, in %d ms",
                r.reached(), r.uses(), r.servedByJdk(), r.resolved(), r.names(), r.providers(),
                asked.stream().filter(r.served()::contains).count(), asked.size(), System.currentTimeMillis() - t0);
        if (log.isDebugEnabled()) {
            r.unresolved().forEach((type, names) -> log.debugf("Unresolved %s names: %s", type, names));
        }
        return new Served(Optional.of(r.served()), inserts ? Optional.empty() : Optional.of(JdkProviders.describe(null)));
    }

    /** The names of the running JDK's providers, as its java.security lists them. */
    private static Set<String> jdkProviderNames() {
        final Set<String> names = new TreeSet<>();
        final Path file = Path.of(System.getProperty("java.home"), "conf", "security", "java.security");
        final Properties p = new Properties();
        try (InputStream in = Files.newInputStream(file)) {
            p.load(in);
        } catch (IOException e) {
            return names;
        }
        for (int n = 1; p.getProperty("security.provider." + n) != null; n++) {
            names.add(p.getProperty("security.provider." + n).trim().split("\\s+")[0]);
        }
        return names;
    }
}
