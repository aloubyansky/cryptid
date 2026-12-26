package io.github.aloubyansky.cryptid.scan;

import io.github.aloubyansky.cryptid.CodeLocation;
import io.github.aloubyansky.cryptid.MethodId;
import io.github.aloubyansky.cryptid.bytecode.CalledMethod;

/**
 * A method installing a security provider, which sets up the order providers serve uses in
 * (roadmap 3b, approach 5): {@code Security.addProvider} appends, after the JDK's providers;
 * {@code Security.insertProviderAt} inserts, possibly before them. The JDK's contract.
 *
 * @param inserts whether it inserts, rather than appends
 * @param at the installing method, its line not known
 */
public record ProviderInstall(boolean inserts, CodeLocation at) {

    static final String SECURITY = "java/security/Security";

    /** A call to {@code Security.addProvider}. */
    static boolean isAppend(CalledMethod cs) {
        return cs.owner().equals(SECURITY) && cs.name().equals("addProvider")
                && cs.descriptor().equals("(Ljava/security/Provider;)I");
    }

    /** A call to {@code Security.insertProviderAt}. */
    static boolean isInsert(CalledMethod cs) {
        return cs.owner().equals(SECURITY) && cs.name().equals("insertProviderAt")
                && cs.descriptor().equals("(Ljava/security/Provider;I)I");
    }

    /** The {@code MethodId} of a method key, {@code internal/Owner.name+descriptor}. */
    static MethodId method(String key) {
        final int dot = key.indexOf('.');
        final int paren = key.indexOf('(', dot);
        return new MethodId(key.substring(0, dot).replace('/', '.'), key.substring(dot + 1, paren), key.substring(paren));
    }
}
