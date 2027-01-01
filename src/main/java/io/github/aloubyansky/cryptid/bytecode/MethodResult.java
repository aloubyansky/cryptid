package io.github.aloubyansky.cryptid.bytecode;

import java.util.List;
import java.util.Set;

/**
 * A method's call sites and what it may return.
 *
 * @param className the class
 * @param method the method, {@code owner.name+descriptor}
 * @param sourceFile the class's source file, with its package path
 * @param calls the call sites, in bytecode order
 * @param returned what the method may return: the objects (origins of this method) and the
 *        parameters it returns; unknown for methods returning nothing or a primitive
 */
public record MethodResult(String className, String method, String sourceFile, List<CallSite> calls, AVal returned) {

    /**
     * Methods of an artifact interpreted with those their values depend on there. The counts are of
     * these methods only, whatever else was interpreted in the artifact for other questions.
     *
     * @param methods the interpreted methods, in the order of the artifact's classes
     * @param names the methods asked for and all theirs may depend on, interpreted or not
     * @param failedMethods the number of them whose bytecode couldn't be interpreted
     * @param unknownOriginReads the field reads in them on objects of unknown origin, which give nothing
     */
    public record Closure(List<MethodResult> methods, Set<String> names, int failedMethods, int unknownOriginReads) {
    }
}
