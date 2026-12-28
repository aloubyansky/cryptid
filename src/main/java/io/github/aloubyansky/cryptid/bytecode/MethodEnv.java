package io.github.aloubyansky.cryptid.bytecode;

import java.util.Map;
import java.util.function.Predicate;

import io.github.aloubyansky.cryptid.program.JarModels;

/**
 * The interprocedural environment a {@link MethodInterpreter} reads from and (in fixpoint mode)
 * writes to while interpreting a single method.
 *
 * <p>
 * Separates intraprocedural bytecode semantics from {@link Analyzer}'s fixpoint scheduling,
 * dependency tracking, and constant-bound specialization: fixpoint interpretation runs against a
 * mutable environment backed by the analyzer's tables and {@link Heap}; specialization runs
 * against a read-only environment whose {@link #putField} is a no-op and whose specialization
 * hooks bind stored parameters and evaluate callees on constants.
 */
interface MethodEnv {

    /** The parsed class models and structural index of the artifact being analyzed. */
    JarModels models();

    /** The object/array/map heap of the analysis (frozen during specialization). */
    Heap heap();

    /** Return summaries of exact methods in other analyzed artifacts. */
    ExternalReturns externalReturns();

    /**
     * What a call to a method of another analyzed artifact returns, recorded as read.
     *
     * @param callee the called method, {@code owner.name+descriptor} as referenced
     * @return its summary, {@link ExternalReturns#PENDING_SUMMARY} if it isn't made yet, or {@code null}
     */
    ExternalReturns.Summary externalReturned(String callee);

    /**
     * What a dispatched call to a resolved method of another analyzed artifact returns, recorded
     * as read.
     *
     * @param target the resolved method, {@code owner.name+descriptor}
     * @return its summary, {@link ExternalReturns#PENDING_SUMMARY} if it isn't made yet, or {@code null}
     */
    ExternalReturns.Summary externalDispatched(String target);

    /**
     * What a static field of another analyzed artifact holds, recorded as read.
     *
     * @param fieldKey {@code owner.name}
     * @return its value, {@link ExternalReturns#PENDING} if it isn't made yet, or {@code null}
     */
    AVal.Passed externalField(String fieldKey);

    /**
     * Returns a stable integer id for an allocation or call site within a method, preserved across
     * fixpoint rounds.
     *
     * @param method the enclosing method, {@code owner.name+descriptor}
     * @param index the instruction's index in the method's code elements
     * @return the site id
     */
    int siteId(String method, int index);

    /**
     * Reads the current abstract value of a field, recording a dependency in fixpoint mode.
     *
     * @param fieldKey {@code owner.name}
     * @return the field's value, or {@code null} if nothing has been stored into it
     */
    AVal fieldValue(String fieldKey);

    /**
     * Merges a value stored into a field (no-op in specializing mode).
     *
     * @param fieldKey {@code owner.name}
     * @param stored the value being stored
     * @param method the storing method, {@code owner.name+descriptor}
     */
    void putField(String fieldKey, AVal stored, String method);

    /**
     * Stores a value into a static field, which other artifacts may read, in fixpoint mode;
     * ignored in specializing mode.
     *
     * @param fieldKey {@code owner.name}
     * @param stored the value being stored
     * @param method the storing method, {@code owner.name+descriptor}
     */
    void putStatic(String fieldKey, AVal stored, String method);

    /**
     * Reads the current return summary of a method in this artifact, recording a dependency in
     * fixpoint mode.
     *
     * @param method {@code owner.name+descriptor}
     * @return what the method may return, or {@code null} if not yet summarized
     */
    AVal returnOf(String method);

    /**
     * Whether a method in this artifact may return its receiver ({@code this}), recording a
     * dependency in fixpoint mode.
     *
     * @param method {@code owner.name+descriptor}
     * @return {@code true} if the method may return {@code this}
     */
    boolean returnsReceiver(String method);

    /**
     * Returns the enum constant field stored at an allocation site by its enum's static
     * initializer, or {@code null}.
     *
     * @param allocationSite the allocation site id
     * @return the enum constant, or {@code null}
     */
    StaticField enumObject(int allocationSite);

    /**
     * Returns the ordinals of an enum class's constants, by constant name, read from its static
     * initializer.
     *
     * @param enumOwner internal name of the enum class
     * @return constant name -> ordinal
     */
    Map<String, Integer> enumOrdinals(String enumOwner);

    /**
     * Returns the {@code switch} case mapped to {@code ordinal} by a synthetic {@code $SwitchMap$}
     * field, read from its class's static initializer, or {@code null} if not found.
     *
     * @param mapOwner internal name of the class holding the switch map
     * @param mapName the switch map field name
     * @param ordinal the enum constant's ordinal
     * @return the switch case value, or {@code null}
     */
    Integer switchMapCase(String mapOwner, String mapName, int ordinal);

    /**
     * Whether this environment is running a constant-bound specialization (enabling constant
     * branch/switch folding, enum constant naming, and callee re-evaluation).
     */
    boolean isSpecializing();

    /**
     * In specializing mode, substitutes bound constants for stored parameters of the specialized
     * constructor/setter; returns {@code value} unchanged in fixpoint mode.
     *
     * @param value the value read from a field
     * @return the value with bound stored parameters substituted
     */
    AVal bindStored(AVal value);

    /**
     * Evaluates an exact/dispatchable callee in this artifact on the constants passed for its
     * selecting parameters, or returns {@code null} if not specializing or not evaluable.
     *
     * @param target the callee, {@code owner.name+descriptor}
     * @param selectors bitmask of the callee's selecting parameters
     * @param args the arguments at the call site
     * @return the evaluated return value, or {@code null}
     */
    AVal evaluatedReturn(String target, long selectors, AVal[] args);

    /**
     * Evaluates an exact callee in another artifact on the constants passed for its selecting
     * parameters, or returns {@code null} if not specializing or not evaluable.
     *
     * @param callee the callee, {@code owner.name+descriptor}
     * @param selectors bitmask of the callee's selecting parameters
     * @param args the arguments at the call site
     * @return the evaluated return value, or {@code null}
     */
    AVal evaluatedExternalReturn(String callee, long selectors, AVal[] args);

    /** The predicate for calls whose control-flow execution order is recorded, or {@code null}. */
    Predicate<CallSite> orderOf();

    /** Whether {@code String.equals} guards on calls are recorded. */
    boolean recordGuards();
}
