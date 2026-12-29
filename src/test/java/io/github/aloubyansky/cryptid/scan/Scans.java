package io.github.aloubyansky.cryptid.scan;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import java.util.Map;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.InputArtifact;
import io.github.aloubyansky.cryptid.bytecode.DemandCallIndex;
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
        final Program program = Programs.read(jars, artifacts.keySet().stream()
                .sorted(Comparator.comparing(ArtifactCoordinates::path))
                .map(c -> InputArtifact.builder(c, artifacts.get(c)).build()).toList());
        final DemandCallIndex callers = new DemandCallIndex(program, BytecodeScanner.orderOf(SPECS));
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
        return scanner.scan(program.artifact(artifact.path()));
    }

    /** Scans a JAR that is a program of its own. */
    public static ArtifactScan alone(JarCache jars, Path jar, ArtifactCoordinates artifact) {
        return read(jars, Map.of(artifact, jar)).scan(artifact);
    }
}
