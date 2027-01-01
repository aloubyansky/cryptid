package io.github.aloubyansky.cryptid.bytecode;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;

import io.github.aloubyansky.cryptid.Limit;
import io.github.aloubyansky.cryptid.bytecode.MethodInterpreter.GivenOnes;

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

    /** The objects given to a method that may decide what its calls pass: some these are on, pass on, or read fields of. */
    GivenOnes objectsUsed(String method);

    /**
     * The objects a value is in a method given some, by class, with the sites creating them, {@link MethodInput#ANY} where
     * not known; {@code null} if their classes aren't.
     */
    Map<String, Set<AVal.Alloc>> objectsOf(AVal value, MethodInput given);

    /** As {@link #objectsOf}, of a value in a method, with all the objects it may be: {@code null} if one isn't known. */
    Map<String, Set<AVal.Alloc>> eachOf(AVal value, String method, MethodInput given);

    /** The constants a value is, those of an enum named by their fields, or {@code null} if not only constants. */
    Set<Object> constantsOf(AVal value);
}
