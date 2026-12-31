package io.github.aloubyansky.cryptid.bytecode;

/**
 * The calls a value came down through as an argument, from the one in the method where it's
 * chosen to the one into the method of the call asked about. Of several ways down from one
 * place, the first in the order of the call sites.
 *
 * @param site the call
 * @param below the calls from the method it calls on, {@code null} if that's the method of the
 *        call asked about
 */
public record Route(Site site, Route below) {
}
