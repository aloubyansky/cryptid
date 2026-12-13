package io.github.aloubyansky.cryptid.cli;

import java.nio.file.Path;
import java.util.Optional;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import org.eclipse.aether.artifact.Artifact;
import org.jboss.logging.Logger;

import io.quarkus.bootstrap.resolver.maven.BootstrapMavenException;
import io.quarkus.bootstrap.resolver.maven.MavenArtifactResolver;

/** Resolves Maven artifacts using the resolver provided by the quarkus-maven-resolver extension. */
@ApplicationScoped
public class ArtifactResolver {

    private static final Logger log = Logger.getLogger(ArtifactResolver.class);

    /** Resolves artifacts from the configured Maven repositories. */
    @Inject
    MavenArtifactResolver resolver;

    /**
     * Resolves an artifact from the local repository, or downloads it from the remote
     * repositories configured in the Maven settings and {@code quarkus.maven-resolver.*}. This
     * method is safe to call from multiple threads.
     *
     * @param artifact the artifact to resolve
     * @return the path to the artifact file, or empty if it couldn't be resolved; the cause is
     *         logged as a warning, with its stack trace at debug level
     */
    public Optional<Path> resolve(Artifact artifact) {
        try {
            return Optional.of(resolver.resolve(artifact).getArtifact().getFile().toPath());
        } catch (BootstrapMavenException e) {
            log.warnf("Can't resolve %s, it isn't analyzed: %s", artifact, rootCause(e));
            log.debugf(e, "Failed to resolve %s", artifact);
            return Optional.empty();
        }
    }

    /** The innermost cause's message, which says what Maven tried, e.g. the repositories. */
    private static String rootCause(Throwable e) {
        Throwable t = e;
        while (t.getCause() != null && t.getCause() != t) {
            t = t.getCause();
        }
        return t.getMessage() == null ? t.toString() : t.getMessage();
    }
}
