package io.github.aloubyansky.cryptid;

/**
 * Reachability was asked for and no entry point was found: none detected in the application's
 * artifacts and none supplied. The analysis fails rather than report every finding as not
 * reached, or as of unknown reachability, which wasn't asked for.
 */
public class NoEntryPointsException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    /** The number of application artifacts searched for entry points. */
    private final int applicationArtifacts;

    /**
     * Creates the exception.
     *
     * @param applicationArtifacts the number of application artifacts searched
     */
    public NoEntryPointsException(int applicationArtifacts) {
        super(applicationArtifacts == 0
                ? "No entry points: no application artifacts to search, and none supplied"
                : "No entry points found in " + applicationArtifacts + " application artifacts, and none supplied");
        this.applicationArtifacts = applicationArtifacts;
    }

    /**
     * The number of application artifacts searched for entry points.
     *
     * @return 0 if no artifact was the application's
     */
    public int applicationArtifacts() {
        return applicationArtifacts;
    }
}
