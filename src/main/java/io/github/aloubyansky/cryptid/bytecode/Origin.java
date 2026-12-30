package io.github.aloubyansky.cryptid.bytecode;

import java.util.Arrays;
import java.util.Objects;
import java.util.Set;

import io.github.aloubyansky.cryptid.bytecode.AVal.Ref;

/**
 * Where objects a value may be come from, by site: a {@code new}, or a call returning them. Part of
 * what interpreting the method the site is in gives, in the method's own terms; {@link HeapView}
 * follows them to the objects.
 */
sealed interface Origin {

    /**
     * A site creating an object or an array.
     *
     * @param type the class it creates, internal name, or the array's descriptor
     */
    record New(String type) implements Origin {

        boolean isArray() {
            return type.charAt(0) == '[';
        }
    }

    /**
     * A call returning an object, as merged over the paths reaching it. What's known of it only
     * grows, over the interpretations of its method, too: see {@link #after}.
     *
     * @param callee the only method it can run, or {@code null}
     * @param opaque whether it may run one that isn't analyzed exactly, e.g. {@code Map.get}
     * @param args its arguments, if its callee's parameters are to be replaced with them, else {@code null}
     * @param receiver its receiver, if it returns that, e.g. a builder's setter, else {@code null}
     * @param lookup the map lookup it is, by contract, or {@code null}
     * @param externalTypes the classes of the objects a method of another artifact returns, or
     *        {@code null} if they aren't known
     * @param externalObjects the objects a method of another artifact returns, see {@link
     *        AVal.Passed#objects}, or {@code null} if it runs none
     */
    record Call(String callee, boolean opaque, AVal[] args, AVal receiver, Lookup lookup, Set<String> externalTypes,
            Set<Ref> externalObjects) implements Origin {

        /**
         * This call with what was known of it before. Must be so, or what's read of it could be
         * less than before, e.g. a call that ran any method and now one, and interpreting again
         * wouldn't have to end.
         *
         * @param before what was known, or {@code null}
         * @param external whether what another artifact's method returns is known now
         * @return what's known
         */
        Call after(Origin before, boolean external) {
            if (!(before instanceof Call b)) {
                return this;
            }
            return new Call(callee != null ? callee : b.callee, opaque || b.opaque, args != null ? args : b.args,
                    receiver != null ? receiver : b.receiver, lookup != null ? lookup : b.lookup,
                    external ? externalTypes : b.externalTypes, external ? externalObjects : b.externalObjects);
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof Call c && opaque == c.opaque && Objects.equals(callee, c.callee)
                    && Arrays.equals(args, c.args) && Objects.equals(receiver, c.receiver)
                    && Objects.equals(lookup, c.lookup) && Objects.equals(externalTypes, c.externalTypes)
                    && Objects.equals(externalObjects, c.externalObjects);
        }

        @Override
        public int hashCode() {
            return Objects.hash(callee, opaque, Arrays.hashCode(args), receiver, lookup, externalTypes, externalObjects);
        }
    }

    /** A map lookup: the map, and the key. */
    record Lookup(AVal map, AVal key) {
    }
}
