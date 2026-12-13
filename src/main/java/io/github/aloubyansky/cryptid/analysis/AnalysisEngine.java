package io.github.aloubyansky.cryptid.analysis;

import java.io.IOException;
import java.nio.file.Path;

import io.github.aloubyansky.cryptid.AnalysisInput;
import io.github.aloubyansky.cryptid.AnalysisOptions;
import io.github.aloubyansky.cryptid.CryptoInventory;
import io.github.aloubyansky.cryptid.scan.BytecodeScanner;
import io.github.aloubyansky.cryptid.spec.EntryPointSpecs;

/**
 * Reusable analysis engine holding the loaded crypto API and entry-point specs across runs.
 *
 * <p>
 * Thread-safe.
 */
public final class AnalysisEngine {

    private final BytecodeScanner scanner;
    private final EntryPointSpecs entryPointSpecs;

    /**
     * Loads the crypto API and entry-point specs.
     *
     * @throws IllegalStateException if the specs can't be loaded
     */
    public AnalysisEngine() {
        this.scanner = new BytecodeScanner();
        try {
            this.entryPointSpecs = EntryPointSpecs.load();
        } catch (IOException e) {
            throw new IllegalStateException("Failed to load the entry-point specs", e);
        }
    }

    /**
     * Describes what detection uses, for logging.
     *
     * @return e.g. {@code 515 crypto API specs}
     */
    public String specSummary() {
        return scanner.specSummary();
    }

    /**
     * Runs an analysis.
     *
     * @param cacheDirectory the directory to keep scans in, or {@code null} for none
     * @param input the artifacts and application information
     * @param options the options
     * @return the resulting inventory
     * @throws IOException if the cache directory can't be prepared
     */
    public CryptoInventory analyze(Path cacheDirectory, AnalysisInput input, AnalysisOptions options) throws IOException {
        return new AnalysisRun(scanner, entryPointSpecs, cacheDirectory, options, input).run();
    }
}
