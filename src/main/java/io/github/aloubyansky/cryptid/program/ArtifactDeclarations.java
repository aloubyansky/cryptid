package io.github.aloubyansky.cryptid.program;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * What an artifact declares that entry points and instantiation need, read without interpreting:
 * its classes' annotations of interest, its service providers and its main class.
 *
 * @param classes the class declarations, see {@link JarModels#declarations}
 * @param services provider class names, binary, by service type, from {@code META-INF/services}
 * @param mainClass the binary name of the manifest's {@code Main-Class}, if any
 * @param missingReferences internal name of a class -> the classes it references that are missing:
 *        in no analyzed artifact and not the JDK's, see {@link JarModels#missingReferences}
 */
public record ArtifactDeclarations(List<ClassDeclaration> classes, Map<String, List<String>> services,
        Optional<String> mainClass, Map<String, Set<String>> missingReferences) {

    /** No declarations, e.g. of an artifact that couldn't be read. */
    public static final ArtifactDeclarations NONE = new ArtifactDeclarations(List.of(), Map.of(), Optional.empty());

    /**
     * Declarations without missing references.
     *
     * @param classes the class declarations
     * @param services provider class names by service type
     * @param mainClass the manifest's main class, if any
     */
    public ArtifactDeclarations(List<ClassDeclaration> classes, Map<String, List<String>> services,
            Optional<String> mainClass) {
        this(classes, services, mainClass, Map.of());
    }

    /** Copies the collections. */
    public ArtifactDeclarations {
        classes = List.copyOf(classes);
        services = Map.copyOf(services);
        missingReferences = Map.copyOf(missingReferences);
    }

    /**
     * These declarations with the classes' missing references.
     *
     * @param missing internal name of a class -> the missing classes it references
     * @return the declarations
     */
    public ArtifactDeclarations withMissingReferences(Map<String, Set<String>> missing) {
        return missing.isEmpty() ? this : new ArtifactDeclarations(classes, services, mainClass, missing);
    }
}
