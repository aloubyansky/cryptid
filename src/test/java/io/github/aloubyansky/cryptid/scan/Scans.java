package io.github.aloubyansky.cryptid.scan;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.function.BiPredicate;
import java.util.stream.IntStream;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.InputArtifact;
import io.github.aloubyansky.cryptid.Limits;
import io.github.aloubyansky.cryptid.bytecode.DemandCallIndex;
import io.github.aloubyansky.cryptid.bytecode.LimitMeter;
import io.github.aloubyansky.cryptid.jca.JdkProviders;
import io.github.aloubyansky.cryptid.jca.ProviderRegistrations;
import io.github.aloubyansky.cryptid.jca.Providers;
import io.github.aloubyansky.cryptid.jca.RegistryTables;
import io.github.aloubyansky.cryptid.program.JarCache;
import io.github.aloubyansky.cryptid.program.Program;
import io.github.aloubyansky.cryptid.program.Programs;
import io.github.aloubyansky.cryptid.spec.Specs;
import io.github.aloubyansky.cryptid.util.Parallel;

/**
 * Scans of a program's artifacts for tests, made as an analysis makes them.
 *
 * @param program the program
 * @param callers resolves values passed in from callers, interpreting them on demand
 * @param scanner the scanner
 */
public record Scans(Program program, DemandCallIndex callers, BytecodeScanner scanner) {

    static final Specs SPECS = Specs.load();

    /** The running JDK's registrations, read once for all tests. */
    private static final class Jdk {
        static final List<ProviderRegistrations.Registrations> REGISTRATIONS = JdkProviders.read(null, null).providers()
                .stream()
                .map(JdkProviders.Provider::registrations)
                .filter(r -> r != null)
                .toList();
    }

    /** Reads JARs, in the order of their coordinates, into a program using a JAR cache the caller closes. */
    static Scans read(JarCache jars, Map<ArtifactCoordinates, Path> artifacts) {
        return read(jars, artifacts, (a, m) -> true);
    }

    /** As {@link #read(JarCache, Map)}, of a program of which it's known which methods may run. */
    static Scans read(JarCache jars, Map<ArtifactCoordinates, Path> artifacts, BiPredicate<String, String> runs) {
        return read(jars, artifacts, runs, Limits.defaults());
    }

    /** As {@link #read(JarCache, Map, BiPredicate)}, keeping to limits. */
    static Scans read(JarCache jars, Map<ArtifactCoordinates, Path> artifacts, BiPredicate<String, String> runs,
            Limits limits) {
        final Program program = Programs.read(jars, artifacts.keySet().stream()
                .sorted(Comparator.comparing(ArtifactCoordinates::path))
                .map(c -> InputArtifact.builder(c, artifacts.get(c)).build()).toList());
        final DemandCallIndex callers = new DemandCallIndex(program, BytecodeScanner.orderOf(SPECS, program), runs,
                new LimitMeter(limits));
        return new Scans(program, callers, new BytecodeScanner(SPECS, program, callers, names(program)::of));
    }

    /** The names of a program's registries and JCA services. */
    static RegistryTables names(Program program) {
        final Providers providers = new Providers(program, j -> ProviderRegistrations.read(program.models(j)),
                () -> Jdk.REGISTRATIONS);
        try {
            return new RegistryTables(SPECS.cryptoApis().registries(), program, providers.names(new Parallel(1)));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** Scans an artifact of the program. */
    ArtifactScan scan(ArtifactCoordinates artifact) {
        return scan(new Parallel(1), List.of(artifact)).get(0);
    }

    /** Scans artifacts of the program together, as an analysis does. */
    List<ArtifactScan> scan(Parallel parallel, List<ArtifactCoordinates> artifacts) {
        return finish(callers, parallel, artifacts.stream().map(a -> scanner.start(program.artifact(a.path()))).toList());
    }

    /** Goes on with scans until all are done, with rounds of an index in between. */
    static List<ArtifactScan> finish(DemandCallIndex callers, Parallel parallel, List<BytecodeScanner.Scanning> scans) {
        final ArtifactScan[] done = new ArtifactScan[scans.size()];
        try {
            for (;;) {
                final List<Integer> open = IntStream.range(0, done.length).filter(i -> done[i] == null).boxed().toList();
                if (open.isEmpty()) {
                    return List.of(done);
                }
                parallel.apply(open, i -> done[i] = scans.get(i).proceed().orElse(null));
                if (Arrays.asList(done).contains(null) && !callers.round()) {
                    throw new AssertionError("Open with nothing to interpret");
                }
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** Scans a JAR that is a program of its own. */
    public static ArtifactScan alone(JarCache jars, Path jar, ArtifactCoordinates artifact) {
        return read(jars, Map.of(artifact, jar)).scan(artifact);
    }
}
