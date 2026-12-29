package io.github.aloubyansky.cryptid.spec;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Executable;
import java.lang.reflect.Method;
import java.security.Key;
import java.security.spec.KeySpec;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.bouncycastle.crypto.AsymmetricBlockCipher;
import org.bouncycastle.crypto.BasicAgreement;
import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.DSA;
import org.bouncycastle.crypto.DerivationFunction;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.EncapsulatedSecretExtractor;
import org.bouncycastle.crypto.EncapsulatedSecretGenerator;
import org.bouncycastle.crypto.KeyGenerationParameters;
import org.bouncycastle.crypto.Mac;
import org.bouncycastle.crypto.PBEParametersGenerator;
import org.bouncycastle.crypto.Signer;
import org.bouncycastle.crypto.StreamCipher;
import org.bouncycastle.crypto.Wrapper;
import org.bouncycastle.crypto.modes.AEADCipher;
import org.bouncycastle.crypto.paddings.BlockCipherPadding;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.KeyParameter;
import org.junit.jupiter.api.Test;

import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.ApiSpec;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.ObjectKind;

/**
 * Checks what the specs say their calls create: that each call creating an object says it, and
 * that it agrees with the Java type of the object where the type tells.
 */
class ApiCreatesTest {

    /** Calls reported on their own that set values on an object, creating none. */
    private static final String SETTERS = "javax.net.ssl.SSLServerSocket#set";

    /** Types telling what their objects are; the first that applies decides. */
    private static final Map<Class<?>, ObjectKind> BY_TYPE = new LinkedHashMap<>();

    static {
        for (Class<?> c : List.of(Key.class, AsymmetricKeyParameter.class, KeyParameter.class)) {
            BY_TYPE.put(c, ObjectKind.KEY);
        }
        for (Class<?> c : List.of(KeySpec.class, KeyGenerationParameters.class, BlockCipherPadding.class)) {
            BY_TYPE.put(c, ObjectKind.PARAMETERS);
        }
        for (Class<?> c : List.of(Digest.class, BlockCipher.class, StreamCipher.class, AsymmetricBlockCipher.class,
                AEADCipher.class, Wrapper.class, Mac.class, Signer.class, DSA.class, BasicAgreement.class,
                DerivationFunction.class, PBEParametersGenerator.class, EncapsulatedSecretGenerator.class,
                EncapsulatedSecretExtractor.class)) {
            BY_TYPE.put(c, ObjectKind.ALGORITHM);
        }
    }

    @Test
    void eachCallCreatingAnObjectSaysWhat() throws Exception {
        final Set<String> missing = new TreeSet<>();
        for (ApiSpec spec : CryptoApiSpecs.load().apis()) {
            if (spec.creates() == null && !spec.api().startsWith(SETTERS)
                    && (spec.api().contains("#<init>") || spec.root() || returnsNewObject(spec))) {
                missing.add(spec.api());
            }
        }
        assertEquals(Set.of(), missing, "Specs of calls creating an object without 'creates'");
    }

    @Test
    void agreesWithTheTypesThatTell() throws Exception {
        final Set<String> wrong = new TreeSet<>();
        int checked = 0;
        for (ApiSpec spec : CryptoApiSpecs.load().apis()) {
            if (spec.creates() == null) {
                continue;
            }
            for (Class<?> type : created(spec)) {
                final Optional<ObjectKind> kind = BY_TYPE.entrySet().stream().filter(e -> e.getKey().isAssignableFrom(type))
                        .map(Map.Entry::getValue).findFirst();
                if (kind.isPresent()) {
                    checked++;
                    if (kind.get() != spec.creates()) {
                        wrong.add(spec.api() + ": " + spec.creates() + ", but " + type.getName() + " is " + kind.get());
                    }
                }
            }
        }
        assertEquals(Set.of(), wrong);
        // most of the specs are Bouncy Castle's, whose types tell
        assertTrue(checked > 250, "Only " + checked + " checked");
        System.out.println("Specs' 'creates' checked by type: " + checked);
    }

    /** A spec of a method its class doesn't have matches no call, and nothing else says so. */
    @Test
    void theApisExist() throws Exception {
        final Set<String> missing = new TreeSet<>();
        for (ApiSpec spec : CryptoApiSpecs.load().apis()) {
            final Optional<Class<?>> owner = owner(spec);
            final String member = spec.api().substring(spec.api().indexOf('#') + 1);
            if (owner.isPresent() && members(owner.get()).noneMatch(m -> matches(member, m))) {
                missing.add(spec.api());
            }
        }
        assertEquals(Set.of(), missing);
    }

    /** Whether calls of a method may match a spec's member, whose parameters may be of the method's types' supertypes. */
    private static boolean matches(String member, Executable method) {
        final int open = member.indexOf('(');
        if (!member.substring(0, open).equals(method instanceof Method ? method.getName() : "<init>")) {
            return false;
        }
        final String parameters = member.substring(open + 1, member.length() - 1);
        if (parameters.equals("...")) {
            return true;
        }
        final String[] types = parameters.isEmpty() ? new String[0] : parameters.split(", ");
        final Class<?>[] actual = method.getParameterTypes();
        boolean same = types.length == actual.length;
        for (int i = 0; same && i < types.length; i++) {
            final Class<?> type = actual[i];
            same = types[i].equals(type.getTypeName()) || load(types[i]).filter(t -> t.isAssignableFrom(type)).isPresent();
        }
        return same;
    }

    /** The methods and constructors of a class, and the methods it inherits, whatever their access. */
    private static Stream<Executable> members(Class<?> c) {
        final Stream.Builder<Executable> result = Stream.builder();
        Stream.of(c.getDeclaredConstructors()).forEach(result);
        Stream.of(c.getMethods()).forEach(result);
        for (Class<?> k = c; k != null; k = k.getSuperclass()) {
            Stream.of(k.getDeclaredMethods()).forEach(result);
        }
        return result.build();
    }

    /** Whether a method returns an object other than the one it's called on. */
    private static boolean returnsNewObject(ApiSpec spec) {
        return created(spec).stream().anyMatch(t -> !t.isPrimitive() && !t.isArray() && !owner(spec).equals(Optional.of(t)));
    }

    /** The types of the objects a spec's calls return or construct; empty if the class isn't on the tests' class path. */
    private static Set<Class<?>> created(ApiSpec spec) {
        final Optional<Class<?>> owner = owner(spec);
        if (owner.isEmpty()) {
            return Set.of();
        }
        final String member = spec.api().substring(spec.api().indexOf('#') + 1);
        final String name = member.substring(0, member.indexOf('('));
        if (name.equals("<init>")) {
            return Set.of(owner.get());
        }
        final String parameters = member.substring(member.indexOf('(') + 1, member.length() - 1);
        return Stream.of(owner.get().getMethods())
                .filter(m -> m.getName().equals(name) && !m.isBridge())
                .filter(m -> parameters.equals("...") || parameters.equals(parameters(m)))
                .map(Method::getReturnType).collect(Collectors.toSet());
    }

    private static String parameters(Executable m) {
        return Stream.of(m.getParameterTypes()).map(Class::getTypeName).collect(Collectors.joining(", "));
    }

    private static Optional<Class<?>> owner(ApiSpec spec) {
        return load(spec.api().substring(0, spec.api().indexOf('#')));
    }

    private static Optional<Class<?>> load(String name) {
        try {
            return Optional.of(Class.forName(name, false, ApiCreatesTest.class.getClassLoader()));
        } catch (ClassNotFoundException | LinkageError e) {
            return Optional.empty();
        }
    }
}
