package io.github.aloubyansky.cryptid.reach;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.aloubyansky.cryptid.TestJars;
import io.github.aloubyansky.cryptid.bytecode.Analyzer;
import io.github.aloubyansky.cryptid.program.ClassInfo;
import io.github.aloubyansky.cryptid.program.Hierarchy;
import io.github.aloubyansky.cryptid.program.JarCache;
import io.github.aloubyansky.cryptid.program.MethodFacts;
import io.github.aloubyansky.cryptid.program.Types;
import io.smallrye.classfile.ClassFile;
import io.smallrye.classfile.ClassModel;
import io.smallrye.classfile.CodeElement;
import io.smallrye.classfile.MethodModel;
import io.smallrye.classfile.instruction.InvokeInstruction;
import io.smallrye.classfile.instruction.LineNumber;

/**
 * Code that can't run because classes it needs are missing, as in Keycloak's distribution without
 * Bouncy Castle's FIPS JARs: an application compiled against a library that isn't there.
 */
class AvailabilityTest {

    private static final Map<String, String> LIBRARY = Map.of(
            "lib/Missing.java", "package lib; public class Missing { public static final Object X = new Object(); }",
            "lib/Factory.java", "package lib; public class Factory { public Object create() { return null; } }",
            "lib/Base.java", "package lib; public class Base {}");

    private static final Map<String, String> APP = Map.of(
            "app/Provider.java", """
                    package app;
                    import java.security.MessageDigest;
                    import lib.Missing;
                    public class Provider {
                        Object field;
                        public Provider() {
                            Missing m = (Missing) find();
                            if (m == null) {
                                field = new Object();
                            }
                            field = Missing.X;
                        }
                        Object find() { return null; }
                        public Object digest() throws Exception { return MessageDigest.getInstance("SHA-256"); }
                        public static Object util() throws Exception { return MessageDigest.getInstance("SHA-1"); }
                    }
                    """,
            "app/Sub.java", """
                    package app;
                    import java.security.MessageDigest;
                    public class Sub extends Provider {
                        public Object sub() throws Exception { return MessageDigest.getInstance("SHA-512"); }
                    }
                    """,
            "app/Wrap.java", """
                    package app;
                    import java.security.MessageDigest;
                    import lib.Factory;
                    public class Wrap {
                        public Object wrap() throws Exception {
                            new Factory().create();
                            return MessageDigest.getInstance("SHA-256");
                        }
                        public Object guarded(boolean b) throws Exception {
                            if (b) {
                                new Factory();
                            }
                            return MessageDigest.getInstance("SHA-384");
                        }
                        public Object caught() throws Exception {
                            try {
                                new Factory();
                            } catch (NoClassDefFoundError e) {
                                // without the library
                            }
                            return MessageDigest.getInstance("MD5");
                        }
                        public Object cast(Object o) throws Exception {
                            lib.Missing m = (lib.Missing) o;
                            return MessageDigest.getInstance("SHA-224");
                        }
                    }
                    """,
            "app/Helper.java", """
                    package app;
                    import java.security.MessageDigest;
                    public class Helper {
                        static void fail() { new lib.Factory(); }
                        public static Object call() throws Exception {
                            fail();
                            return MessageDigest.getInstance("SHA-256");
                        }
                    }
                    """,
            "app/Extended.java", """
                    package app;
                    import java.security.MessageDigest;
                    public class Extended extends lib.Base {
                        public static Object use() throws Exception { return MessageDigest.getInstance("SHA-1"); }
                    }
                    """);

    @TempDir
    static Path tmp;

    private static Availability availability;
    private static Map<String, byte[]> classFiles;

    @BeforeAll
    static void analyze() throws Exception {
        final Path lib = TestJars.compile(tmp, "lib", LIBRARY, null);
        final Path app = TestJars.compile(tmp, "app", APP, lib);
        try (JarCache jarCache = new JarCache()) {
            final Analyzer analyzer = new Analyzer();
            analyzer.addJar(app, jarCache);
            final Hierarchy hierarchy = new Hierarchy();
            final Map<String, ClassInfo> infos = analyzer.classInfos();
            hierarchy.add(infos);
            // the library isn't in the distribution
            final Map<String, Set<String>> referencing = analyzer.missingReferences(Types::isJdkClass);
            final Set<String> missing = new HashSet<>();
            referencing.values().forEach(missing::addAll);
            final Map<String, Collection<String>> callers = new HashMap<>();
            for (MethodFacts m : analyzer.graphFacts()) {
                for (MethodFacts.Call c : m.calls()) {
                    callers.computeIfAbsent(hierarchy.declaring(c.owner() + "." + c.name() + c.descriptor()),
                            k -> new HashSet<>())
                            .add(m.method().substring(0, m.method().indexOf('.')));
                }
            }
            classFiles = new HashMap<>();
            for (String c : infos.keySet()) {
                classFiles.put(c, jarCache.read(app, c));
            }
            availability = Availability.compute(referencing.keySet(), missing, hierarchy::get, infos.keySet(),
                    hierarchy::declaring,
                    k -> callers.getOrDefault(k, List.of()), classFiles::get);
        }
    }

    @Test
    void missingClasses() {
        assertEquals(Set.of("lib.Base", "lib.Factory", "lib.Missing"), availability.missing());
    }

    /** As FIPS1402Provider: a constructor that needs the library on every path, after a cast that passes on null. */
    @Test
    void classWithoutInstances() {
        assertEquals(List.of("lib.Missing"), stops("app/Provider", "digest"));
        // a static method doesn't need an instance
        assertNull(stops("app/Provider", "util"));
        // a subclass's constructor calls the superclass's
        assertEquals(List.of("lib.Missing"), stops("app/Sub", "sub"));
    }

    /** As FIPSAesKeyWrapAlgorithmProvider: a call after the library's object is created, on every path. */
    @Test
    void callAfterMissingClass() {
        assertEquals(List.of("lib.Factory"), stops("app/Wrap", "wrap"));
        assertNull(stops("app/Wrap", "guarded"));
        assertNull(stops("app/Wrap", "caught"));
        assertNull(stops("app/Wrap", "cast"));
    }

    @Test
    void callAfterMethodThatNeverReturns() {
        assertEquals(List.of("lib.Factory"), stops("app/Helper", "call"));
    }

    @Test
    void missingSupertype() {
        assertEquals(List.of("lib.Base"), stops("app/Extended", "use"));
    }

    /** What stops the call to {@code getInstance} in a method, by the method's name. */
    private static List<String> stops(String className, String methodName) {
        final ClassModel cm = ClassFile.of().parse(classFiles.get(className));
        final List<List<String>> found = new ArrayList<>();
        for (MethodModel mm : cm.methods()) {
            if (!mm.methodName().stringValue().equals(methodName)) {
                continue;
            }
            final String key = className + "." + methodName + mm.methodType().stringValue();
            int line = 0;
            for (CodeElement el : mm.code().orElseThrow()) {
                if (el instanceof LineNumber ln) {
                    line = ln.line();
                } else if (el instanceof InvokeInstruction ii && ii.name().stringValue().equals("getInstance")) {
                    found.add(availability.stops(key, line,
                            ii.owner().asInternalName() + "." + ii.name().stringValue() + ii.type().stringValue()));
                }
            }
        }
        assertEquals(1, found.size(), className + "." + methodName);
        return found.get(0);
    }
}
