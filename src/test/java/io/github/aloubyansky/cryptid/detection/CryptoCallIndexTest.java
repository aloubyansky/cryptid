package io.github.aloubyansky.cryptid.detection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import javax.tools.ToolProvider;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.bytecode.AVal;
import io.github.aloubyansky.cryptid.bytecode.Analyzer;
import io.github.aloubyansky.cryptid.bytecode.Call;
import io.github.aloubyansky.cryptid.bytecode.CallChain;
import io.github.aloubyansky.cryptid.bytecode.CallResolver;
import io.github.aloubyansky.cryptid.bytecode.MethodResult;
import io.github.aloubyansky.cryptid.detection.CryptoCallIndex.CryptoApiCall;
import io.github.aloubyansky.cryptid.program.Hierarchy;
import io.github.aloubyansky.cryptid.program.Types;
import io.github.aloubyansky.cryptid.spec.CryptoApiMatcher;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs;

/**
 * Checks the crypto objects of a method: which calls create each object, which are its events,
 * and how an argument refers to the object passed.
 */
class CryptoCallIndexTest {

    private static final String SOURCE = """
            package org.acme;

            import javax.crypto.Cipher;
            import javax.crypto.spec.GCMParameterSpec;
            import javax.crypto.spec.SecretKeySpec;

            public class Encrypt {
                public byte[] run(byte[] secret, byte[] data) throws Exception {
                    SecretKeySpec key = new SecretKeySpec(secret, "AES");
                    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                    cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, new byte[12]));
                    return cipher.doFinal(data);
                }
            }
            """;

    @TempDir
    Path tmp;

    @Test
    void objectsHaveTheirCreationsAndEvents() throws Exception {
        final MethodResult run = analyze("org/acme/Encrypt.java", SOURCE).stream()
                .filter(m -> m.method().contains(".run(")).findFirst().orElseThrow();
        final CryptoCallIndex index = Findings.index(List.of(run), new CryptoApiMatcher(CryptoApiSpecs.load()),
                new Types(getClass().getClassLoader()));

        final CryptoApiCall getInstance = call(index, "getInstance");
        final CryptoApiCall init = call(index, "init");
        final CryptoApiCall keySpec = index.calls().stream()
                .filter(c -> c.spec().api().startsWith("javax.crypto.spec.SecretKeySpec#<init>")).findFirst().orElseThrow();

        // the cipher: created by getInstance, init is an event on it
        final List<CryptoApiCall> cipher = createdBy(index, getInstance).stream().map(CryptoCallIndex.Reached::call).toList();
        assertEquals(getInstance, cipher.get(0));
        assertTrue(cipher.contains(init), cipher.toString());

        // init's key argument refers to the object SecretKeySpec's constructor creates
        final List<CryptoApiCall> keyCalls = related(index, init, init.site().args()[1], CallChain.ROOT)
                .stream().map(CryptoCallIndex.Reached::call).toList();
        assertEquals(List.of(keySpec), keyCalls);
        assertEquals(List.of(keySpec), createdBy(index, keySpec).stream().map(CryptoCallIndex.Reached::call).toList());

        // getInstance reports a finding on its own; init and the specs only contribute
        assertTrue(index.roots().contains(getInstance));
        assertTrue(!index.roots().contains(init));
    }

    private static final String ACROSS_METHODS = """
            package org.acme;

            import java.security.Key;
            import javax.crypto.Cipher;
            import javax.crypto.spec.SecretKeySpec;

            public class Across {
                // a factory: the cipher it returns is initialized by its callers
                static Cipher create() throws Exception {
                    return Cipher.getInstance("AES/GCM/NoPadding");
                }

                public byte[] encrypt(byte[] secret, byte[] data) throws Exception {
                    Cipher cipher = create();
                    cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(secret, "AES"));
                    return cipher.doFinal(data);
                }

                // a helper: the cipher passed in is initialized here, with the caller's key
                static void configure(Cipher c, Key key) throws Exception {
                    c.init(Cipher.DECRYPT_MODE, key);
                }

                public byte[] decrypt(byte[] secret, byte[] data) throws Exception {
                    Cipher cipher = Cipher.getInstance("DES/CBC/PKCS5Padding");
                    configure(cipher, new SecretKeySpec(secret, "DES"));
                    return cipher.doFinal(data);
                }
            }
            """;

    @Test
    void objectsAreFollowedAcrossMethods() throws Exception {
        final List<MethodResult> methods = analyze("org/acme/Across.java", ACROSS_METHODS);
        final CryptoCallIndex index = Findings.index(methods, new CryptoApiMatcher(CryptoApiSpecs.load()),
                new Types(getClass().getClassLoader()));

        final CryptoApiCall aes = index.roots().stream().filter(c -> c.site().method().contains(".create(")).findFirst()
                .orElseThrow();
        final CryptoApiCall des = index.roots().stream()
                .filter(c -> c.site().method().contains(".decrypt(")
                        && c.spec().api().startsWith("javax.crypto.Cipher#getInstance"))
                .findFirst().orElseThrow();

        // the factory's cipher: init in the caller, reached through the returned object
        final List<CryptoCallIndex.Reached> aesCalls = createdBy(index, aes);
        final CryptoCallIndex.Reached aesInit = aesCalls.stream()
                .filter(r -> r.call().spec().api().startsWith("javax.crypto.Cipher#init")).findFirst()
                .orElseThrow(() -> new AssertionError("init after create() not reached: " + aesCalls));
        assertTrue(aesInit.call().site().method().contains(".encrypt("), aesInit.toString());

        // the helper's init on the cipher passed in, with the path through configure
        final List<CryptoCallIndex.Reached> desCalls = createdBy(index, des);
        final CryptoCallIndex.Reached desInit = desCalls.stream()
                .filter(r -> r.call().spec().api().startsWith("javax.crypto.Cipher#init")).findFirst()
                .orElseThrow(() -> new AssertionError("init in configure() not reached: " + desCalls));
        assertTrue(desInit.call().site().method().contains(".configure("), desInit.toString());
        assertEquals(1, desInit.path().depth());

        // the helper's key parameter resolves to this caller's key, through the path
        final CryptoApiCall init = desInit.call();
        final List<CryptoApiCall> keys = related(index, init, init.site().args()[1], desInit.path()).stream()
                .map(CryptoCallIndex.Reached::call).toList();
        assertEquals(1, keys.size(), keys.toString());
        assertTrue(keys.get(0).site().method().contains(".decrypt("), keys.toString());
        assertTrue(keys.get(0).spec().api().startsWith("javax.crypto.spec.SecretKeySpec#<init>"), keys.toString());

        // the factory's own index alone doesn't see the caller's init
        final MethodResult create = methods.stream().filter(m -> m.method().contains(".create(")).findFirst()
                .orElseThrow();
        assertTrue(createdBy(Findings.index(List.of(create), new CryptoApiMatcher(CryptoApiSpecs.load()),
                new Types(getClass().getClassLoader())), aes).stream()
                .noneMatch(r -> r.call().spec().api().startsWith("javax.crypto.Cipher#init")));
    }

    private static final String RESULTS = """
            package org.acme;

            import java.security.Key;
            import javax.crypto.Cipher;
            import javax.crypto.spec.SecretKeySpec;

            public class Results {
                // a helper creating one key
                static Key key(byte[] secret) {
                    return new SecretKeySpec(secret, "AES");
                }

                // a helper returning what it's given
                static Key same(Key k) {
                    return k;
                }

                // a helper returning one of two keys
                static Key either(byte[] secret, boolean des) {
                    return des ? new SecretKeySpec(secret, "DES") : new SecretKeySpec(secret, "Blowfish");
                }

                // a factory returning one of two ciphers
                static Cipher cipher(boolean des) throws Exception {
                    return des ? Cipher.getInstance("DES") : Cipher.getInstance("AES");
                }

                public void helper(byte[] secret) throws Exception {
                    Cipher.getInstance("AES/GCM/NoPadding").init(Cipher.ENCRYPT_MODE, key(secret));
                }

                public void passedThrough(byte[] secret) throws Exception {
                    Cipher.getInstance("AES/CBC/NoPadding").init(Cipher.ENCRYPT_MODE, same(new SecretKeySpec(secret, "AES")));
                }

                public void choice(byte[] secret) throws Exception {
                    Cipher.getInstance("AES/CTR/NoPadding").init(Cipher.ENCRYPT_MODE, either(secret, true));
                }

                public void factory(byte[] secret) throws Exception {
                    cipher(true).init(Cipher.ENCRYPT_MODE, new SecretKeySpec(secret, "DES"));
                }
            }
            """;

    /**
     * A call's result is the object the callee returns, followed into the callee when it returns
     * one object, e.g. a key a helper creates, or one of several, each apart; not back
     * into the callee an object was returned from, whose other objects are other objects.
     */
    @Test
    void aCallsResultIsTheObjectTheCalleeReturns() throws Exception {
        final CryptoCallIndex index = Findings.index(analyze("org/acme/Results.java", RESULTS),
                new CryptoApiMatcher(CryptoApiSpecs.load()), new Types(getClass().getClassLoader()));

        // the helper's key, reached into the helper
        final List<CryptoCallIndex.Reached> helper = keyOf(index, ".helper(");
        assertEquals(1, helper.size(), helper.toString());
        assertTrue(helper.get(0).call().site().method().contains(".key("), helper.toString());
        assertEquals(1, helper.get(0).path().depth());

        // a parameter returned is the caller's argument, through the path
        final List<CryptoCallIndex.Reached> passed = keyOf(index, ".passedThrough(");
        assertEquals(1, passed.size(), passed.toString());
        assertTrue(passed.get(0).call().site().method().contains(".passedThrough("), passed.toString());

        // one of two keys: each an object of its own
        final CryptoApiCall choice = initOf(index, ".choice(");
        final List<ObjectId> keys = index.objects(choice, choice.site().args()[1], CallChain.ROOT).ids();
        assertEquals(2, keys.size(), keys.toString());
        for (ObjectId key : keys) {
            final List<CryptoCallIndex.Reached> one = index.calls(key).calls();
            assertEquals(1, one.size(), one.toString());
            assertTrue(one.get(0).call().site().method().contains(".either("), one.toString());
        }

        // the AES cipher the factory returns isn't initialized with the caller's DES key: the
        // caller's result is the DES cipher too, which isn't the AES cipher's
        final List<CryptoApiCall> ciphers = index.roots().stream().filter(c -> c.site().method().contains(".cipher(")).toList();
        assertEquals(2, ciphers.size(), ciphers.toString());
        // in bytecode order: DES, then AES
        final CryptoApiCall aes = ciphers.get(1);
        assertTrue(createdBy(index, aes).stream()
                .noneMatch(r -> r.call().spec().api().startsWith("javax.crypto.Cipher#getInstance") && r.call() != aes));
    }

    /** The calls of the key passed to the {@code Cipher.init} of a method. */
    private static List<CryptoCallIndex.Reached> keyOf(CryptoCallIndex index, String method) {
        final CryptoApiCall init = initOf(index, method);
        return related(index, init, init.site().args()[1], CallChain.ROOT);
    }

    private static CryptoApiCall initOf(CryptoCallIndex index, String method) {
        return index.calls().stream()
                .filter(c -> c.site().method().contains(method) && c.spec().api().startsWith("javax.crypto.Cipher#init("))
                .findFirst().orElseThrow();
    }

    /** The calls of the objects a value of a call may be. */
    private static List<CryptoCallIndex.Reached> related(CryptoCallIndex index, CryptoApiCall at, AVal value, CallChain path) {
        return index.objects(at, value, path).ids().stream().flatMap(id -> index.calls(id).calls().stream()).toList();
    }

    /** The calls of the object a call creates. */
    private static List<CryptoCallIndex.Reached> createdBy(CryptoCallIndex index, CryptoApiCall call) {
        return index.calls(ObjectId.in(call, call.site().created(), CallChain.ROOT)).calls();
    }

    /**
     * An object a JAR's method returns is followed to callers in another JAR, through the
     * interface they call it on: a crypto provider's cipher, initialized by the code asking for it,
     * as Keycloak's {@code DefaultCryptoProvider.getAesGcmCipher} and {@code
     * AesGcmEncryptionProvider.encryptBytes}. The caller's calls are located in its artifact.
     */
    @Test
    void anObjectReturnedToACallerInAnotherJarIsFollowedThere() throws Exception {
        final Path providerClasses = compile("provider", null, "org/acme/api/Crypto.java", """
                package org.acme.api;
                public interface Crypto {
                    javax.crypto.Cipher gcm() throws Exception;
                }
                """, "org/acme/impl/Provider.java", """
                package org.acme.impl;
                public class Provider implements org.acme.api.Crypto {
                    public javax.crypto.Cipher gcm() throws Exception {
                        return javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
                    }
                }
                """);
        final Path userClasses = compile("user", providerClasses, "org/acme/user/User.java",
                """
                        package org.acme.user;
                        public class User {
                            public byte[] encrypt(org.acme.api.Crypto crypto, java.security.Key key, byte[] iv, byte[] data) throws Exception {
                                javax.crypto.Cipher c = crypto.gcm();
                                c.init(javax.crypto.Cipher.ENCRYPT_MODE, key, new javax.crypto.spec.GCMParameterSpec(128, iv));
                                return c.doFinal(data);
                            }
                        }
                        """);
        final List<MethodResult> provider = interpret(providerClasses);
        final List<MethodResult> user = interpret(userClasses);
        final ArtifactCoordinates userArtifact = ArtifactCoordinates.jar("org.acme", "user", "1");
        // the calls through the interface, as the run's index finds them
        final Types types = new Types(getClass().getClassLoader());
        final ArtifactCoordinates providerArtifact = ArtifactCoordinates.jar("org.acme", "provider", "1");
        final CallResolver program = new Findings.Only(provider, types) {
            @Override
            public List<Call> callsReaching(String method) {
                return method.equals("org/acme/impl/Provider.gcm()Ljavax/crypto/Cipher;")
                        ? user.stream().flatMap(m -> m.calls().stream().filter(cs -> cs.name().equals("gcm"))
                                .map(cs -> new Call(m, cs, userArtifact, "org.acme/user/1/"))).toList()
                        : List.of();
            }

            @Override
            public Hierarchy.View view(String artifact) {
                return new Hierarchy().view(List.of());
            }
        };
        final CryptoCallIndex index = new CryptoCallIndex(provider, program, types, providerArtifact,
                new CryptoApiMatcher(CryptoApiSpecs.load()));

        final CryptoApiCall getInstance = call(index, "getInstance");
        final List<CryptoCallIndex.Reached> reached = createdBy(index, getInstance);
        final CryptoCallIndex.Reached init = reached.stream().filter(r -> r.call().site().name().equals("init")).findFirst()
                .orElseThrow(() -> new AssertionError("init not reached: " + reached));
        assertTrue(init.call().site().method().startsWith("org/acme/user/User.encrypt("), init.toString());
        assertEquals(userArtifact, init.call().call().artifact());
        assertEquals(providerArtifact, getInstance.call().artifact());
        // the GCM parameters, an argument of init, in the caller's method
        final List<CryptoCallIndex.Reached> spec = related(index, init.call(), init.call().site().args()[2],
                init.path());
        assertTrue(spec.stream().anyMatch(r -> r.call().site().owner().equals("javax/crypto/spec/GCMParameterSpec")),
                spec.toString());
    }

    /** Compiles sources into a directory of their own, with another on the classpath. */
    private Path compile(String name, Path classpath, String... pathsAndSources) throws Exception {
        final List<String> args = new ArrayList<>(List.of("-g", "-d", tmp.resolve("classes-" + name).toString()));
        if (classpath != null) {
            args.addAll(List.of("-cp", classpath.toString()));
        }
        for (int i = 0; i < pathsAndSources.length; i += 2) {
            final Path src = tmp.resolve("src-" + name).resolve(pathsAndSources[i]);
            Files.createDirectories(src.getParent());
            Files.writeString(src, pathsAndSources[i + 1]);
            args.add(src.toString());
        }
        Files.createDirectories(tmp.resolve("classes-" + name));
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, args.toArray(String[]::new)));
        return tmp.resolve("classes-" + name);
    }

    private static List<MethodResult> interpret(Path classes) throws Exception {
        final Analyzer analyzer = new Analyzer();
        analyzer.addClasses(classes);
        return analyzer.analyze();
    }

    private List<MethodResult> analyze(String path, String source) throws Exception {
        return interpret(compile(Integer.toString(path.hashCode()), null, path, source));
    }

    private static CryptoApiCall call(CryptoCallIndex index, String name) {
        return index.calls().stream()
                .filter(c -> c.spec().api().startsWith("javax.crypto.Cipher#" + name + "("))
                .findFirst().orElseThrow(() -> new AssertionError("no call to Cipher." + name + " in " + index.calls()));
    }
}
