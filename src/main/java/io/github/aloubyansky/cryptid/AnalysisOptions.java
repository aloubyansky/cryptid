package io.github.aloubyansky.cryptid;

/** How to analyze: options that may differ from one analysis to the next. */
public final class AnalysisOptions {

    private final int threads;
    private final boolean rescan;
    private final boolean reachability;
    private final Limits limits;

    private AnalysisOptions(Builder b) {
        this.threads = b.threads;
        this.rescan = b.rescan;
        this.reachability = b.reachability;
        this.limits = b.limits;
    }

    /**
     * The default options.
     *
     * @return one thread per available processor, results reused, reachability computed, the default limits
     */
    public static AnalysisOptions defaults() {
        return builder().build();
    }

    /**
     * Starts options with the defaults.
     *
     * @return a builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * How many threads analyze artifacts.
     *
     * @return at least 1; the available processors by default
     */
    public int threads() {
        return threads;
    }

    /**
     * Whether results of earlier analyses are ignored. Fresh results are still kept.
     *
     * @return {@code true} to analyze every artifact again; {@code false} by default
     */
    public boolean rescan() {
        return rescan;
    }

    /**
     * Whether reachability is computed: entry points searched for in the application's artifacts,
     * added to those supplied, and the call graph walked from them. Without it, every finding is
     * reported with unknown reachability, including a provider's that only a JDK callback reads.
     *
     * @return {@code true} by default; then an analysis finding no entry point fails with {@link
     *         NoEntryPointsException}, rather than report reachability it couldn't compute
     */
    public boolean reachability() {
        return reachability;
    }

    /**
     * What the analysis keeps to, trading precision for time.
     *
     * @return the limits; {@link Limits#defaults} by default
     */
    public Limits limits() {
        return limits;
    }

    /** Builds options. */
    public static final class Builder {

        private int threads = Runtime.getRuntime().availableProcessors();
        private boolean rescan;
        private boolean reachability = true;
        private Limits limits = Limits.defaults();

        private Builder() {
        }

        /**
         * Sets how many threads analyze artifacts.
         *
         * @param threads the number; values below 1 mean 1
         * @return this builder
         */
        public Builder threads(int threads) {
            this.threads = Math.max(1, threads);
            return this;
        }

        /**
         * Sets whether results of earlier analyses are ignored.
         *
         * @param rescan {@code true} to analyze every artifact again
         * @return this builder
         */
        public Builder rescan(boolean rescan) {
            this.rescan = rescan;
            return this;
        }

        /**
         * Sets whether reachability is computed.
         *
         * @param reachability {@code false} to report every finding with unknown reachability,
         *        without searching for entry points
         * @return this builder
         */
        public Builder reachability(boolean reachability) {
            this.reachability = reachability;
            return this;
        }

        /**
         * Sets the analysis's limits.
         *
         * @param limits the limits
         * @return this builder
         */
        public Builder limits(Limits limits) {
            this.limits = limits;
            return this;
        }

        /**
         * Builds the options.
         *
         * @return the options
         */
        public AnalysisOptions build() {
            return new AnalysisOptions(this);
        }
    }
}
