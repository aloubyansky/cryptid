package io.github.aloubyansky.cryptid.bytecode;

import java.util.Arrays;
import java.util.Map;
import java.util.Set;

import io.github.aloubyansky.cryptid.program.CalledMethod;
import io.github.aloubyansky.cryptid.program.Types;

/**
 * A method or constructor invocation found in the bytecode, with the abstract values of its
 * receiver and arguments.
 */
public final class CallSite implements CalledMethod {
    /** See {@link #id()}. */
    final int id;
    /** See {@link #method()}. */
    final String method;
    /** See {@link #sourceFile()}. */
    final String sourceFile;
    /** See {@link #owner()}. */
    final String owner;
    /** See {@link #name()}. */
    final String name;
    /** See {@link #descriptor()}. */
    final String descriptor;
    /** See {@link #isStatic()}. */
    final boolean isStatic;
    /** See {@link #line()}. */
    final int line;
    /** The receiver, merged into by the interpreter on every path reaching the call. */
    AVal receiver;
    /** See {@link #receiverTypes()}. */
    Set<String> receiverTypes;
    /** The arguments, merged into by the interpreter on every path reaching the call. */
    AVal[] args;
    /**
     * Id of the object this call creates: the {@code new} for constructors, the call itself for methods returning objects; -1
     * otherwise.
     */
    int created = -1;
    /** The call's element index in its method's code, the same in every interpretation of it; -1 for a method reference. */
    int index = -1;
    /** Whether it runs the method named whatever the object's class: a constructor, or {@code super.m()}. */
    boolean special;
    /** Ids of the calls with the same signature in the same method that may run after this one. */
    Set<Integer> followedBy = Set.of();
    /** Ids of the {@code String.equals} tests this call is reached through with one result only -> that result. */
    Map<Integer, Boolean> guards = Map.of();

    /**
     * Creates a call site with unknown receiver and arguments, which the interpreter then merges
     * values into.
     *
     * @param id the call site's id, unique within its {@code Analyzer}
     * @param method the calling method, {@code owner.name+descriptor} with the internal class name
     * @param sourceFile the caller's source file, from the class's {@code SourceFile} attribute
     * @param owner the internal name of the class the call names
     * @param name the called method's name, {@code <init>} for a constructor
     * @param descriptor the called method's descriptor
     * @param isStatic whether the call is {@code invokestatic}
     * @param line the call's line, {@code 0} without a line number table
     * @param argCount the number of arguments, without the receiver
     */
    public CallSite(int id, String method, String sourceFile, String owner, String name, String descriptor, boolean isStatic,
            int line, int argCount) {
        this.id = id;
        this.method = method;
        this.sourceFile = sourceFile;
        this.owner = owner;
        this.name = name;
        this.descriptor = descriptor;
        this.isStatic = isStatic;
        this.line = line;
        this.args = new AVal[argCount];
        Arrays.fill(args, AVal.UNKNOWN);
        this.receiver = AVal.UNKNOWN;
    }

    /** The same call in another JAR's copy of the class: calls are told apart by identity. */
    CallSite copy() {
        final CallSite c = new CallSite(id, method, sourceFile, owner, name, descriptor, isStatic, line, args.length);
        c.receiver = receiver;
        c.receiverTypes = receiverTypes;
        c.args = args;
        c.created = created;
        c.index = index;
        c.special = special;
        c.followedBy = followedBy;
        c.guards = guards;
        return c;
    }

    /**
     * The call site's id, unique within its {@code Analyzer}; also the origin of the object a
     * call returning one creates.
     *
     * @return the id
     */
    public int id() {
        return id;
    }

    /**
     * The calling method.
     *
     * @return {@code owner.name+descriptor}, with the internal class name
     */
    public String method() {
        return method;
    }

    /**
     * The caller's source file, without the artifact path.
     *
     * @return the path, e.g. {@code org/acme/App.java}
     */
    public String sourceFile() {
        return sourceFile;
    }

    @Override
    public String owner() {
        return owner;
    }

    @Override
    public String name() {
        return name;
    }

    @Override
    public String descriptor() {
        return descriptor;
    }

    @Override
    public boolean isStatic() {
        return isStatic;
    }

    /**
     * The call's element index in its method's code, the same in every interpretation of it.
     *
     * @return the index, {@code -1} for a method reference
     */
    public int index() {
        return index;
    }

    /**
     * The call's line.
     *
     * @return the line, {@code 0} if the class has no line number table
     */
    public int line() {
        return line;
    }

    /**
     * The object the call is made on, merged over all paths reaching the call.
     *
     * @return the receiver, {@link AVal#UNKNOWN} for a static call
     */
    public AVal receiver() {
        return receiver;
    }

    /**
     * The classes of the objects the call is made on, by which the JVM picks the method it runs.
     *
     * @return the classes, or {@code null} if not all are known, or the call doesn't pick by them:
     *         a static one, a constructor's, {@code super.m()}
     */
    public Set<String> receiverTypes() {
        return receiverTypes;
    }

    /**
     * The one method the call runs by the classes of its receiver.
     *
     * @param types the class table the call sees
     * @return {@code owner.name+descriptor}, or {@code null} if the classes aren't known or run several
     */
    public String runs(Types types) {
        if (receiverTypes == null) {
            return null;
        }
        String result = null;
        for (String t : receiverTypes) {
            final String m = types.declared(t, name + descriptor);
            if (m == null || result != null && !result.equals(m)) {
                return null;
            }
            result = m;
        }
        return result;
    }

    /**
     * The arguments, merged over all paths reaching the call.
     *
     * @return the arguments by position, without the receiver; the array itself, not a copy
     */
    public AVal[] args() {
        return args;
    }

    /**
     * Whether this call may run after another one in the same method, on some path: false for
     * calls on exclusive branches, e.g. in the branches of an {@code if} chain, which are
     * alternatives; true for calls in sequence, or in a loop.
     *
     * @param other a call with the same signature in the same method
     * @return whether a path leads from one to the other, either way
     */
    public boolean ordered(CallSite other) {
        return followedBy.contains(other.id) || other.followedBy.contains(id);
    }

    /**
     * The tests this call is reached through with one result only, as Bouncy Castle's {@code
     * addPSSSignature} registers some aliases in an {@code if (mgf.equals("MGF1"))}: the ids of the
     * {@code String.equals} calls whose result decides it, each with the result every path to this
     * call needs. Recorded only when asked for ({@link Analyzer#recordGuards()}).
     *
     * @return test call id -> the result needed; empty if none or not recorded
     */
    public Map<Integer, Boolean> guards() {
        return guards;
    }

    /**
     * The object the call creates: the one its {@code new} allocated for a constructor, the
     * returned one, identified by the call's {@link #id()}, for a method returning an object.
     *
     * @return the object's origin, or {@code -1} for a call creating none
     */
    public int created() {
        return created;
    }

    /**
     * The called method in sonar-java's signature format.
     *
     * @return e.g. {@code javax.crypto.Cipher#getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;}
     */
    public String signature() {
        return owner.replace('/', '.') + "#" + name + descriptor;
    }

    @Override
    public String toString() {
        return signature() + "@" + line;
    }
}
