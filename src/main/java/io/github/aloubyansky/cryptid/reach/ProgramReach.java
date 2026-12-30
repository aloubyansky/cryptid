package io.github.aloubyansky.cryptid.reach;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BiPredicate;
import java.util.function.Function;

import org.jboss.logging.Logger;

import io.github.aloubyansky.cryptid.AnalysisInput;
import io.github.aloubyansky.cryptid.AnalysisOptions;
import io.github.aloubyansky.cryptid.AssetOccurrence;
import io.github.aloubyansky.cryptid.CodeLocation;
import io.github.aloubyansky.cryptid.EntryPoint;
import io.github.aloubyansky.cryptid.NoEntryPointsException;
import io.github.aloubyansky.cryptid.program.CallGraph;
import io.github.aloubyansky.cryptid.program.Program;
import io.github.aloubyansky.cryptid.spec.EntryPointSpecs;

/**
 * What of a program can run: which code its entry points reach, and which can't run because
 * classes it needs are missing.
 *
 * <p>
 * With reachability turned off, what the entry points reach isn't known, while what can't run is.
 *
 * <p>
 * Thread-safe, and usable after the program is closed.
 */
public final class ProgramReach {

    private static final Logger log = Logger.getLogger(ProgramReach.class);

    private static final EntryPointDetector.Result NOTHING_DETECTED = new EntryPointDetector.Result(List.of(), Map.of(),
            Set.of());

    private final List<EntryPoint> entryPoints;
    private final boolean known;
    private final Function<CodeLocation, AssetOccurrence.Reach> reachability;
    private final BiPredicate<String, String> mayRun;
    private final Availability availability;

    private ProgramReach(List<EntryPoint> entryPoints, boolean known,
            Function<CodeLocation, AssetOccurrence.Reach> reachability, BiPredicate<String, String> mayRun,
            Availability availability) {
        this.entryPoints = List.copyOf(entryPoints);
        this.known = known;
        this.reachability = reachability;
        this.mayRun = mayRun;
        this.availability = availability;
    }

    /**
     * Finds what of a program can run. The entry points are those supplied and those detected in
     * the application's artifacts, and the callbacks of the classes that become instantiated.
     *
     * @param program the program
     * @param input what the caller knows of the application: entry points and instantiated classes
     * @param options whether to find what the entry points reach
     * @param specs the entry-point and instantiation specs
     * @param services the classes methods create as services of providers
     * @return what can run
     * @throws NoEntryPointsException if there's no entry point, unless reachability is turned off
     */
    public static ProgramReach of(Program program, AnalysisInput input, AnalysisOptions options, EntryPointSpecs specs,
            List<ServiceCreation> services) {
        if (!options.reachability()) {
            log.infof("Reachability turned off: entry points aren't searched for, and every finding is reported as unknown");
            return new ProgramReach(input.entryPoints(), false, l -> AssetOccurrence.Reach.UNKNOWN, (a, m) -> true,
                    Availability.of(program));
        }
        final int application = (int) program.artifacts().stream().filter(Program.Artifact::application).count();
        final EntryPointDetector.Result detected = detect(program, application, specs);
        final Availability availability = Availability.of(program);
        final List<EntryPoint> roots = new ArrayList<>(input.entryPoints());
        roots.addAll(detected.entryPoints());
        if (roots.isEmpty()) {
            throw new NoEntryPointsException(application);
        }
        final long t0 = System.currentTimeMillis();
        final Set<String> runtimeInstantiated = new HashSet<>(detected.instantiated());
        input.instantiatedClasses().forEach(c -> runtimeInstantiated.add(c.replace('.', '/')));
        final CallGraph calls = program.graph();
        final ReachabilityWalk walk = new ReachabilityWalk(calls, program.classes(), roots, detected.callbacks())
                .skipping(availability).creating(services);
        final ReachabilityWalk.Summary summary = walk.walk(runtimeInstantiated);
        log.infof("Reached %d of %d methods from %d entry points (%d roots, %d callbacks of instantiated classes),"
                + " %d types instantiated, in %d ms",
                summary.reachedMethods(), calls.methodCount(), summary.entryPoints().size(), roots.size(),
                summary.entryPoints().size() - roots.size(), summary.instantiatedTypes(), System.currentTimeMillis() - t0);
        return new ProgramReach(summary.entryPoints(), true, l -> reach(calls, walk, availability, l), (a, m) -> {
            final int id = calls.method(a, m);
            return id < 0 || walk.isReached(id);
        }, availability);
    }

    /** Finds the entry points in the application's artifacts, and the classes instantiated without a visible {@code new}. */
    private static EntryPointDetector.Result detect(Program program, int application, EntryPointSpecs specs) {
        if (application == 0) {
            log.infof("No application artifacts: entry points aren't searched for");
            return NOTHING_DETECTED;
        }
        final EntryPointDetector.Result detected = new EntryPointDetector(specs, program.classes()).detect(program.artifacts());
        if (log.isDebugEnabled()) {
            for (EntryPoint e : detected.entryPoints()) {
                log.debugf("Entry point %s %s %s %s, authenticated: %s", e.kind(), e.exposure(), e.address().orElse("-"),
                        e.method(), e.authenticated().map(String::valueOf).orElse("?"));
            }
        }
        log.infof(
                "Found %d entry points in %d application artifacts %s, %d callbacks in %d classes, and %d classes instantiated"
                        + " without a visible new",
                detected.entryPoints().size(), application, EntryPointDetector.summary(detected.entryPoints()),
                detected.callbackCount(), detected.callbacks().size(), detected.instantiated().size());
        return detected;
    }

    private static AssetOccurrence.Reach reach(CallGraph calls, ReachabilityWalk walk, Availability availability,
            CodeLocation l) {
        if (l.artifact() == null) {
            return AssetOccurrence.Reach.UNKNOWN;
        }
        final int m = calls.method(l.artifact().path(), Availability.key(l.method()));
        return walk.isReached(m) && availability.stops(l) == null
                ? new AssetOccurrence.Reach(AssetOccurrence.Reachability.REACHED, walk.entryPointsOf(m), walk.pathTo(m))
                : AssetOccurrence.Reach.NOT_REACHED;
    }

    /**
     * Whether a method may run, as far as that's known.
     *
     * @param artifact the path of its artifact
     * @param method the method, {@code owner.name+descriptor}
     * @return {@code false} if it isn't reached; {@code true} if it is, isn't found, or reachability is
     *         turned off
     */
    public boolean mayRun(String artifact, String method) {
        return mayRun.test(artifact, method);
    }

    /**
     * The entry points: those supplied, those detected, then the callbacks that became entry
     * points. With reachability turned off, those supplied.
     *
     * @return the entry points
     */
    public List<EntryPoint> entryPoints() {
        return entryPoints;
    }

    /**
     * Whether it's known what the entry points reach.
     *
     * @return {@code false} if reachability is turned off
     */
    public boolean isKnown() {
        return known;
    }

    /**
     * How the code at a location is reached.
     *
     * @param location the location
     * @return whether it is reached, from which entry points and by which path; unknown if
     *         reachability is turned off
     */
    public AssetOccurrence.Reach at(CodeLocation location) {
        return reachability.apply(location);
    }

    /**
     * The missing classes the code at a location can't run without.
     *
     * @param location the location
     * @return their binary names, sorted; {@code null} if the code may run
     */
    public List<String> missingFor(CodeLocation location) {
        return availability.stops(location);
    }
}
