package io.github.aloubyansky.cryptid.detection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.bytecode.Analyzer;
import io.github.aloubyansky.cryptid.bytecode.Callers;
import io.github.aloubyansky.cryptid.bytecode.CallSite;
import io.github.aloubyansky.cryptid.bytecode.JarMethods;
import io.github.aloubyansky.cryptid.bytecode.Types;
import io.github.aloubyansky.cryptid.detection.CryptoObjectGraph.CryptoApiCall;
import io.github.aloubyansky.cryptid.detection.CryptoObjectGraph.CryptoObject;
import io.github.aloubyansky.cryptid.spec.CryptoApiMatcher;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Checks the crypto objects of a method: which calls create each object, which are its events,
 * and how an argument refers to the object passed.
 */
class CryptoObjectGraphTest {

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
        final Path src = tmp.resolve("src/org/acme/Encrypt.java");
        Files.createDirectories(src.getParent());
        Files.writeString(src, SOURCE);
        final Path classes = tmp.resolve("classes");
        Files.createDirectories(classes);
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-g", "-d", classes.toString(), src.toString()));

        final Analyzer analyzer = new Analyzer();
        analyzer.addClasses(classes);
        final Analyzer.MethodResult run = analyzer.analyze().stream().filter(m -> m.method().contains(".run(")).findFirst().orElseThrow();
        final CryptoObjectGraph graph = CryptoObjectGraph.of(run, new CryptoApiMatcher(CryptoApiSpecs.load()), new Types(getClass().getClassLoader()));

        final CryptoApiCall getInstance = call(graph, "getInstance");
        final CryptoApiCall init = call(graph, "init");
        final CryptoApiCall keySpec = graph.calls().stream()
                .filter(c -> c.spec().api().startsWith("javax.crypto.spec.SecretKeySpec#<init>")).findFirst().orElseThrow();

        // the cipher: created by getInstance, init is an event on it
        final CryptoObject cipher = graph.object(getInstance.site(), getInstance.site().created()).orElseThrow();
        assertEquals(List.of(getInstance), cipher.creations());
        assertTrue(cipher.events().contains(init), "events: " + cipher.events());

        // init's key argument refers to the object SecretKeySpec's constructor creates
        final List<CryptoApiCall> keyCalls = graph.related(init.site(), init.site().args()[1], CallChain.ROOT)
                .stream().map(CryptoObjectGraph.Reached::call).toList();
        assertEquals(List.of(keySpec), keyCalls);
        final CryptoObject key = graph.object(keySpec.site(), keySpec.site().created()).orElseThrow();
        assertEquals(List.of(keySpec), key.creations());
        assertEquals(List.of(), key.events());

        // getInstance reports a finding on its own; init and the specs only contribute
        assertTrue(graph.roots().contains(getInstance));
        assertTrue(!graph.roots().contains(init));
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
        final List<Analyzer.MethodResult> methods = analyze("org/acme/Across.java", ACROSS_METHODS);
        final CryptoObjectGraph graph = CryptoObjectGraph.of(methods, new CryptoApiMatcher(CryptoApiSpecs.load()),
                new Types(getClass().getClassLoader()));

        final CryptoApiCall aes = graph.roots().stream().filter(c -> c.site().method().contains(".create(")).findFirst().orElseThrow();
        final CryptoApiCall des = graph.roots().stream()
                .filter(c -> c.site().method().contains(".decrypt(") && c.spec().api().startsWith("javax.crypto.Cipher#getInstance"))
                .findFirst().orElseThrow();

        // the factory's cipher: init in the caller, reached through the returned object
        final List<CryptoObjectGraph.Reached> aesCalls = graph.createdBy(aes.site(), CallChain.ROOT);
        final CryptoObjectGraph.Reached aesInit = aesCalls.stream()
                .filter(r -> r.call().spec().api().startsWith("javax.crypto.Cipher#init")).findFirst()
                .orElseThrow(() -> new AssertionError("init after create() not reached: " + aesCalls));
        assertTrue(aesInit.call().site().method().contains(".encrypt("), aesInit.toString());

        // the helper's init on the cipher passed in, with the path through configure
        final List<CryptoObjectGraph.Reached> desCalls = graph.createdBy(des.site(), CallChain.ROOT);
        final CryptoObjectGraph.Reached desInit = desCalls.stream()
                .filter(r -> r.call().spec().api().startsWith("javax.crypto.Cipher#init")).findFirst()
                .orElseThrow(() -> new AssertionError("init in configure() not reached: " + desCalls));
        assertTrue(desInit.call().site().method().contains(".configure("), desInit.toString());
        assertEquals(1, desInit.path().frames().size());

        // the helper's key parameter resolves to this caller's key, through the path
        final CallSite init = desInit.call().site();
        final List<CryptoApiCall> keys = graph.related(init, init.args()[1], desInit.path()).stream()
                .map(CryptoObjectGraph.Reached::call).toList();
        assertEquals(1, keys.size(), keys.toString());
        assertTrue(keys.get(0).site().method().contains(".decrypt("), keys.toString());
        assertTrue(keys.get(0).spec().api().startsWith("javax.crypto.spec.SecretKeySpec#<init>"), keys.toString());

        // the factory's own graph alone doesn't see the caller's init
        final Analyzer.MethodResult create = methods.stream().filter(m -> m.method().contains(".create(")).findFirst().orElseThrow();
        assertTrue(CryptoObjectGraph.of(create, new CryptoApiMatcher(CryptoApiSpecs.load()), new Types(getClass().getClassLoader()))
                .createdBy(aes.site(), CallChain.ROOT).stream()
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
     * one object, e.g. a key a helper creates; not when it returns one of several, and not back
     * into the callee an object was returned from, whose other objects are other objects.
     */
    @Test
    void aCallsResultIsTheObjectTheCalleeReturns() throws Exception {
        final CryptoObjectGraph graph = CryptoObjectGraph.of(analyze("org/acme/Results.java", RESULTS),
                new CryptoApiMatcher(CryptoApiSpecs.load()), new Types(getClass().getClassLoader()));

        // the helper's key, reached into the helper
        final List<CryptoObjectGraph.Reached> helper = keyOf(graph, ".helper(");
        assertEquals(1, helper.size(), helper.toString());
        assertTrue(helper.get(0).call().site().method().contains(".key("), helper.toString());
        assertEquals(1, helper.get(0).path().frames().size());

        // a parameter returned is the caller's argument, through the path
        final List<CryptoObjectGraph.Reached> passed = keyOf(graph, ".passedThrough(");
        assertEquals(1, passed.size(), passed.toString());
        assertTrue(passed.get(0).call().site().method().contains(".passedThrough("), passed.toString());

        // one of two keys: neither, rather than both as one, unless one is chosen
        assertEquals(List.of(), keyOf(graph, ".choice("));
        final CallSite choiceInit = graph.calls().stream()
                .filter(c -> c.site().method().contains(".choice(") && c.spec().api().startsWith("javax.crypto.Cipher#init("))
                .findFirst().orElseThrow().site();
        final List<CryptoObjectGraph.Alternative> alternatives = graph.alternatives(choiceInit, choiceInit.args()[1]);
        assertEquals(2, alternatives.size(), alternatives.toString());
        for (CryptoObjectGraph.Alternative a : alternatives) {
            final List<CryptoObjectGraph.Reached> one = graph.related(choiceInit, choiceInit.args()[1], CallChain.ROOT, a);
            assertEquals(1, one.size(), one.toString());
            assertTrue(one.get(0).call().site().method().contains(".either("), one.toString());
        }

        // the AES cipher the factory returns isn't initialized with the caller's DES key: the
        // caller's result is the DES cipher too, which isn't the AES cipher's
        final List<CryptoApiCall> ciphers = graph.roots().stream().filter(c -> c.site().method().contains(".cipher(")).toList();
        assertEquals(2, ciphers.size(), ciphers.toString());
        // in bytecode order: DES, then AES
        final CryptoApiCall aes = ciphers.get(1);
        assertTrue(graph.createdBy(aes.site(), CallChain.ROOT).stream()
                .noneMatch(r -> r.call().spec().api().startsWith("javax.crypto.Cipher#getInstance") && r.call() != aes));
    }

    /** The calls of the key passed to the {@code Cipher.init} of a method. */
    private static List<CryptoObjectGraph.Reached> keyOf(CryptoObjectGraph graph, String method) {
        final CallSite init = graph.calls().stream()
                .filter(c -> c.site().method().contains(method) && c.spec().api().startsWith("javax.crypto.Cipher#init("))
                .findFirst().orElseThrow().site();
        return graph.related(init, init.args()[1], CallChain.ROOT);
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
        final Path userClasses = compile("user", providerClasses, "org/acme/user/User.java", """
                package org.acme.user;
                public class User {
                    public byte[] encrypt(org.acme.api.Crypto crypto, java.security.Key key, byte[] iv, byte[] data) throws Exception {
                        javax.crypto.Cipher c = crypto.gcm();
                        c.init(javax.crypto.Cipher.ENCRYPT_MODE, key, new javax.crypto.spec.GCMParameterSpec(128, iv));
                        return c.doFinal(data);
                    }
                }
                """);
        final List<Analyzer.MethodResult> provider = interpret(providerClasses);
        final List<Analyzer.MethodResult> user = interpret(userClasses);
        final ArtifactCoordinates userArtifact = ArtifactCoordinates.jar("org.acme", "user", "1");
        // the calls through the interface, as the run's index finds them
        final Function<String, List<Callers.Call>> reaching = method -> method.equals("org/acme/impl/Provider.gcm()Ljavax/crypto/Cipher;")
                ? user.stream().flatMap(m -> m.calls().stream().filter(cs -> cs.name().equals("gcm"))
                        .map(cs -> new Callers.Call(null, null, m, cs, userArtifact, "org.acme/user/1/"))).toList()
                : List.of();
        final Types types = new Types(getClass().getClassLoader());
        final CryptoObjectGraph graph = CryptoObjectGraph.of(new JarMethods(provider, types, "org.acme/provider/1", reaching, a -> types),
                new CryptoApiMatcher(CryptoApiSpecs.load()));

        final CryptoApiCall getInstance = call(graph, "getInstance");
        final List<CryptoObjectGraph.Reached> reached = graph.createdBy(getInstance.site(), CallChain.ROOT);
        final CryptoObjectGraph.Reached init = reached.stream().filter(r -> r.call().site().name().equals("init")).findFirst()
                .orElseThrow(() -> new AssertionError("init not reached: " + reached));
        assertTrue(init.call().site().method().startsWith("org/acme/user/User.encrypt("), init.toString());
        assertEquals(userArtifact, graph.artifact(init.call()));
        assertEquals(null, graph.artifact(getInstance), "the provider's own call is in the JAR the graph is for");
        // the GCM parameters, an argument of init, in the caller's method
        final List<CryptoObjectGraph.Reached> spec = graph.related(init.call().site(), init.call().site().args()[2], init.path());
        assertTrue(spec.stream().anyMatch(r -> r.call().site().owner().equals("javax/crypto/spec/GCMParameterSpec")), spec.toString());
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

    private static List<Analyzer.MethodResult> interpret(Path classes) throws Exception {
        final Analyzer analyzer = new Analyzer();
        analyzer.addClasses(classes);
        return analyzer.analyze();
    }

    private List<Analyzer.MethodResult> analyze(String path, String source) throws Exception {
        final Path src = tmp.resolve("src-" + path.hashCode()).resolve(path);
        Files.createDirectories(src.getParent());
        Files.writeString(src, source);
        final Path classes = tmp.resolve("classes-" + path.hashCode());
        Files.createDirectories(classes);
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-g", "-d", classes.toString(), src.toString()));
        final Analyzer analyzer = new Analyzer();
        analyzer.addClasses(classes);
        return analyzer.analyze();
    }

    private static CryptoApiCall call(CryptoObjectGraph graph, String name) {
        return graph.calls().stream()
                .filter(c -> c.spec().api().startsWith("javax.crypto.Cipher#" + name + "("))
                .findFirst().orElseThrow(() -> new AssertionError("no call to Cipher." + name + " in " + graph.calls()));
    }
}
