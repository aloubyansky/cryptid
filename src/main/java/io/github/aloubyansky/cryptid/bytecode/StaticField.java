package io.github.aloubyansky.cryptid.bytecode;

/**
 * A static field of a class outside the analysis, as a constant: its value isn't known, but its
 * owner and name say what it is, e.g. Bouncy Castle FIPS's {@code FipsAES.KW}, chosen in code that
 * ships without the FIPS library.
 *
 * <p>
 * Its text is the bare name, what sonar-cryptography's mappers recognize such constants by,
 * e.g. {@code ml_kem_1024} of {@code MLKEMParameters}; a spec's names table can name it by its
 * qualified name instead, see {@link #qualified()}.
 *
 * @param owner the internal name of the field's class, e.g. {@code org/bouncycastle/crypto/fips/FipsAES}
 * @param name the field's name, e.g. {@code KW}
 */
public record StaticField(String owner, String name) implements Comparable<StaticField> {

    /**
     * The field's qualified name, as names tables key it: the class's binary name with {@code $}
     * as {@code .}, then the field's.
     *
     * @return e.g. {@code org.bouncycastle.crypto.fips.FipsAES.KW} or {@code
     *     org.bouncycastle.crypto.fips.FipsSHS.Algorithm.SHA256}
     */
    public String qualified() {
        return owner.replace('/', '.').replace('$', '.') + "." + name;
    }

    /** By qualified name, so that fields of equal names in two classes are two constants in a sorted set. */
    @Override
    public int compareTo(StaticField o) {
        final int c = owner.compareTo(o.owner);
        return c != 0 ? c : name.compareTo(o.name);
    }

    /** The bare name, as a constant's text. */
    @Override
    public String toString() {
        return name;
    }
}
