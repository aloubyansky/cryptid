package io.github.aloubyansky.cryptid.bytecode;

import java.util.Collection;
import java.util.Comparator;
import java.util.List;
import java.util.Set;

/**
 * What methods and static fields of other analyzed artifacts produce, for an {@link Analyzer}
 * interpreting one artifact: the summary of a method a call runs (exact or dispatched by receiver
 * class), and the value of a static field, as interpreting them in their own artifact gives. A
 * summary or field not made yet is {@link #PENDING_SUMMARY} / {@link #PENDING}, and values only
 * grow: a reader is interpreted again when they do, so that what it gives doesn't depend on the
 * order questions are asked in.
 */
public interface ExternalReturns {

    /**
     * What a method of another analyzed artifact returns: its value without local objects, whether
     * it may return its receiver ({@code this}), and the known allocated classes of its returned
     * objects.
     *
     * @param value the returned value
     * @param returnsReceiver whether the method may return its receiver ({@code this})
     * @param returnedTypes internal class names of allocated objects returned when all have known
     *        allocated classes; empty otherwise
     */
    record Summary(AVal.Passed value, boolean returnsReceiver, Set<String> returnedTypes) {

        /** Canonicalizes {@code returnedTypes} in natural order. */
        public Summary {
            returnedTypes = OrderedSet.copyOf(returnedTypes, Comparator.naturalOrder());
        }

        /**
         * Creates a summary carrying only a value, without receiver-return or returned-type facts.
         *
         * @param value the returned value
         */
        public Summary(AVal.Passed value) {
            this(value, false, Set.of());
        }
    }

    /** A field value not made yet, told apart by identity: its read gives no value yet. */
    AVal.Passed PENDING = AVal.PENDING.passed();

    /** A method summary not made yet, told apart by identity: its call gives no value yet. */
    Summary PENDING_SUMMARY = new Summary(PENDING);

    /** No other artifacts: calls into them return what nothing is known about. */
    ExternalReturns NONE = call -> null;

    /**
     * What a call returns, as summarized so far.
     *
     * @param call the called method, {@code owner.name+descriptor} as referenced
     * @return the summary, {@link #PENDING_SUMMARY} if it isn't made yet, or {@code null} if the
     *         call doesn't run exactly one method of another analyzed artifact, or what it returns
     *         isn't known
     */
    Summary returned(String call);

    /**
     * Has a summary made that {@link #returned} or {@link #dispatched} gave as not made yet: its
     * reader is told once it is. Asked for by interpreting a method only, not by evaluating one.
     *
     * @param method the method, {@code owner.name+descriptor} as referenced
     */
    default void request(String method) {
    }

    /**
     * Resolves a call to the one method of another analyzed artifact it can run whatever object it's
     * called on: the one the class named declares or inherits, where it can't be overridden or the
     * call is {@code super.m()}.
     *
     * @param named the called method, {@code owner.name+descriptor} as referenced
     * @param special whether the call runs the method named, not an override of it
     * @return the method, with the class declaring it as owner, or {@code null}
     */
    default String inheritedTarget(String named, boolean special) {
        return null;
    }

    /**
     * Resolves a virtual or interface call on a known concrete receiver class to the implementing
     * method in another analyzed artifact, or {@code null} if not in another analyzed artifact.
     *
     * @param receiverType internal name of the receiver's concrete class
     * @param member {@code name+descriptor}
     * @return the implementing method {@code owner.name+descriptor} in another artifact, or {@code null}
     */
    default String dispatchTarget(String receiverType, String member) {
        return null;
    }

    /**
     * What a resolved method of another analyzed artifact returns (from {@link #dispatchTarget} or
     * {@link #inheritedTarget}),
     * as summarized so far.
     *
     * @param target the resolved method, {@code owner.name+descriptor}
     * @return the summary, {@link #PENDING_SUMMARY} if it isn't made yet, or {@code null}
     */
    default Summary dispatched(String target) {
        return null;
    }

    /**
     * What a static field of another analyzed artifact holds, as summarized so far.
     *
     * @param field the field, {@code owner.name}
     * @return the field's value, {@link #PENDING} if its writers aren't settled yet, or
     *         {@code null} if the field isn't in another analyzed artifact or nothing was stored
     */
    default AVal.Passed field(String field) {
        return null;
    }

    /**
     * Has the writers of a static field interpreted that {@link #field} gave as not settled yet, as
     * {@link #request} does for a method.
     *
     * @param field the field, {@code owner.name}
     */
    default void requestField(String field) {
    }

    /**
     * What of a field's value some objects hold, of this artifact or another: what's stored only into
     * others left out, if that's known.
     *
     * @param method the method reading it, {@code owner.name+descriptor}
     * @param field the field, {@code owner.name}
     * @param objects the sites creating the objects
     * @param value what's stored into the field in any object
     * @return what they hold, or {@link AVal#PENDING} if it isn't known yet what's stored into which
     */
    default AVal held(String method, String field, Collection<Integer> objects, AVal value) {
        return value;
    }

    /**
     * As {@link #held}, for a question: if it isn't known yet, the question has no answer until it is.
     *
     * @return what they hold, or the value as it is
     */
    default AVal heldOnceKnown(String method, String field, Collection<Integer> objects, AVal value) {
        return value;
    }

    /**
     * Has it found out what's stored into a field of which object, {@link #held} having given it as
     * not known yet: its reader is told once it is.
     *
     * @param field the field, {@code owner.name}
     */
    default void requestHeld(String field) {
    }

    /**
     * What a call returns for constants passed for some of its parameters, the called method
     * interpreted with them in its artifact ({@link Analyzer#returnGiven(String, MethodInput)}).
     *
     * @param call the called method, {@code owner.name+descriptor} as referenced
     * @param bound per parameter index, the constant passed, or {@code null}
     * @return what it returns, or {@code null} if it isn't evaluated
     */
    default AVal.Passed evaluated(String call, List<Object> bound) {
        return null;
    }

    /**
     * What a method returns called with objects of some classes, interpreted for them in its
     * artifact ({@link Analyzer#returnGiven(String, GivenObjects)}).
     *
     * @param target the method, {@code owner.name+descriptor} as referenced
     * @param classes the classes
     * @return what it returns, or {@code null} if it can't be interpreted
     */
    default AVal.Passed returnedGiven(String target, GivenObjects classes) {
        return null;
    }

    /**
     * Has a method interpreted that a question needs, of this artifact or another: the question has
     * no answer until it is.
     *
     * @param method the method, {@code owner.name+descriptor} as referenced
     */
    default void need(String method) {
    }

    /**
     * Whether the question being answered needs a method that isn't interpreted yet.
     *
     * @return {@code true} if what's found for it isn't to be kept
     */
    default boolean open() {
        return false;
    }

    /**
     * Whether a class is in another analyzed artifact, as the interpreted artifact sees the
     * classes: its static fields are the analysis's, not a library's whose names say what they are.
     *
     * @param internalName the class
     * @return {@code true} if another analyzed artifact has it
     */
    default boolean inOtherArtifact(String internalName) {
        return false;
    }
}
