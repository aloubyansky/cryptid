package io.github.aloubyansky.cryptid.detection;

import io.github.aloubyansky.cryptid.bytecode.CallSite;

/**
 * A detection to translate and report on its own.
 *
 * @param loc where to report it: the matched call, or for a value resolved from a caller, the
 *        caller's call site
 * @param call the matched call
 * @param event its event tree
 * @param variant whether it is one of several findings of the call, one per combination of the
 *        values its arguments may have, or a value resolved from a caller, one of those its callers
 *        pass; such a value may be one the API rejects at runtime
 * @param servedClass for a value a callback only the JDK calls reads, the class a registration
 *        serving a reached use has to name for it to be reported, see {@code Callers.Hit}; {@code null}
 *        otherwise
 */
public record Finding(Loc loc, CallSite call, CryptoEvent event, boolean variant, String servedClass) {

    /**
     * A detection reported unconditionally.
     *
     * @param loc where to report it
     * @param call the matched call
     * @param event its event tree
     * @param variant whether it is one of several findings of the call
     */
    public Finding(Loc loc, CallSite call, CryptoEvent event, boolean variant) {
        this(loc, call, event, variant, null);
    }
}
