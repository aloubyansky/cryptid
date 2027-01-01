package io.github.aloubyansky.cryptid.bytecode;

/**
 * A value resolved from a caller.
 *
 * @param value the constant
 * @param site the call site passing it
 * @param chain the calls it came down through, the one passing it first, {@code null} if not known, e.g. for a value kept in
 *        a field on the way
 * @param servedClass for a value of a callback only the JDK calls, e.g. a provider's {@code
 *     engineGenerateKey}, on objects the JCA creates from registrations: the class the value is
 *        chosen in, which a registration serving a reached use has to name for the value to be
 *        reported (roadmap: provider resolution); {@code null} otherwise
 * @param open whether the value the site passes may also be other than its constants, e.g. a
 *        runtime value on some path: the constants found there aren't all it may choose
 * @param row for a value of one of the objects a map holds, looked up by a key that isn't known,
 *        the lookup; {@code null} otherwise. The site is where the row is made, which doesn't
 *        choose it for the call: it's one of the lookup's alternatives
 */
public record Hit(Object value, Site site, CallChain chain, String servedClass, boolean open, Lookup row) {

    /** A value its site chooses. */
    public Hit(Object value, Site site, CallChain chain, String servedClass, boolean open) {
        this(value, site, chain, servedClass, open, null);
    }

    /** The value as a row of a lookup, unless it's one of another already. */
    Hit asRow(Lookup lookup) {
        return row != null ? this : new Hit(value, site, chain, servedClass, open, lookup);
    }

    /** A row's value an argument passes, with the call passing it and that call's chain. */
    Hit passedBy(Site by, CallChain down) {
        return row.by() != null ? this
                : new Hit(value, site, down, servedClass, open, new Lookup(by));
    }
}
