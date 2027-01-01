package io.github.aloubyansky.cryptid.bytecode;

import java.util.Collection;

/**
 * What an {@link Analyzer} can't tell while it interprets, and leaves to who drives it: which object
 * holds what, known only once all that stores into a field is interpreted, and what a question needs
 * that isn't interpreted.
 */
interface Deferred {

    /** Nobody drives the analyzer: an object holds what any does, and what isn't interpreted isn't known. */
    Deferred NONE = new Deferred() {
    };

    /**
     * What of a field's value some objects hold: what's stored only into others left out, if that's
     * known.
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
     * not known yet: its readers are interpreted again once it is.
     *
     * @param field the field, {@code owner.name}
     */
    default void requestHeld(String field) {
    }

    /**
     * Has a method interpreted that a question needs: the question has no answer until it is.
     *
     * @param method the method, {@code owner.name+descriptor}
     */
    default void need(String method) {
    }

    /**
     * Whether the question being answered needs something that isn't known yet.
     *
     * @return {@code true} if what's found for it isn't to be kept
     */
    default boolean open() {
        return false;
    }
}
