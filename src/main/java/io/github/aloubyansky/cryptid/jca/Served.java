package io.github.aloubyansky.cryptid.jca;

import java.util.Optional;
import java.util.Set;

/**
 * Which analyzed providers' classes serve the JCA uses that are reached.
 *
 * @param classes the classes, binary names; empty if it isn't known, e.g. with reachability turned
 *        off, and any may
 * @param jdk the JDK whose providers were taken to serve first, if they were consulted
 */
public record Served(Optional<Set<String>> classes, Optional<String> jdk) {

    /** It isn't known which classes serve uses. */
    public static final Served UNKNOWN = new Served(Optional.empty(), Optional.empty());

    /**
     * Whether a provider's class may serve a reached use.
     *
     * @param className the class's binary name
     * @return {@code false} if it's known not to
     */
    public boolean mayServe(String className) {
        return classes.isEmpty() || classes.get().contains(className);
    }
}
