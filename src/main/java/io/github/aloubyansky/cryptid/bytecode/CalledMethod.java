package io.github.aloubyansky.cryptid.bytecode;

/**
 * The method a call names, as its instruction has it: all that finding calls of an API needs,
 * without the values passed.
 */
public interface CalledMethod {

    /**
     * The class the call names, which may be a subtype of the class declaring the method.
     *
     * @return the internal name, e.g. {@code javax/crypto/Cipher}
     */
    String owner();

    /**
     * The called method's name.
     *
     * @return the name, {@code <init>} for a constructor
     */
    String name();

    /**
     * The called method's descriptor.
     *
     * @return the descriptor, e.g. {@code (Ljava/lang/String;)Ljavax/crypto/Cipher;}
     */
    String descriptor();

    /**
     * Whether the call is static, i.e. has no receiver.
     *
     * @return {@code true} for {@code invokestatic}
     */
    boolean isStatic();

    /**
     * A called method by its names alone.
     *
     * @param owner the internal name of the class the call names
     * @param name the method's name, {@code <init>} for a constructor
     * @param descriptor the method's descriptor
     * @param isStatic whether the call is static
     */
    record Named(String owner, String name, String descriptor, boolean isStatic) implements CalledMethod {
    }
}
