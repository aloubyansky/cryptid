package io.github.aloubyansky.cryptid.bytecode;

import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;

import io.github.aloubyansky.cryptid.Limit;

/** The program's methods as interpreted so far, for following constants through them, see {@link Facts}. */
interface Interpreted {

    /** Asks a part of a question: empty if it has no answer yet. */
    <T> Optional<T> ask(Supplier<T> question);

    /** Says that the question asked has no answer yet. */
    void leaveOpen();

    /** The analysis's limits. */
    LimitMeter limits();

    /** The calls a method makes with an input, or {@code null} if it can't be interpreted, or isn't yet. */
    List<CallSite> callsGiven(String method, MethodInput input, Set<Limit> reached);

    /** The constants a value is, those of an enum named by their fields, or {@code null} if not only constants. */
    Set<Object> constantsOf(AVal value);
}
