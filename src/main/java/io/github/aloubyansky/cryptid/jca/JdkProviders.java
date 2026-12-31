package io.github.aloubyansky.cryptid.jca;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.stream.Stream;

import io.github.aloubyansky.cryptid.bytecode.AVal;
import io.github.aloubyansky.cryptid.bytecode.Analyzer;
import io.github.aloubyansky.cryptid.bytecode.CallSite;
import io.github.aloubyansky.cryptid.bytecode.MethodResult;
import io.smallrye.classfile.Attributes;
import io.smallrye.classfile.ClassFile;
import io.smallrye.classfile.ClassModel;
import io.smallrye.classfile.attribute.ModuleAttribute;
import io.smallrye.classfile.attribute.ModuleProvideInfo;
import io.smallrye.classfile.extras.reflect.AccessFlag;

/**
 * A JDK's security providers, in the order its {@code java.security} lists them, with their
 * registrations read from its runtime image, never run (roadmap 3b, approach 5).
 *
 * <p>
 * Nothing about the JDK's providers is given by hand: which classes are providers comes from
 * the modules' descriptors ({@code provides java.security.Provider with ...}), a provider's name
 * from the constant its constructor passes to {@code Provider}'s, and its registrations from its
 * package, read with {@link ProviderRegistrations}. The order is the JDK's {@code
 * conf/security/java.security}, with the properties of an override file replacing its own, as the
 * JDK's {@code -Djava.security.properties=<file>} does.
 */
public final class JdkProviders {

    /**
     * A provider {@code java.security} lists.
     *
     * @param name the name it's listed by: a provider name, or a class name
     * @param className the provider's class, binary name
     * @param registrations what it registers, read from the JDK; {@code null} for a provider that
     *        isn't the JDK's, e.g. Bouncy Castle's FIPS provider configured for a deployment, to be
     *        found among the analyzed artifacts
     */
    public record Provider(String name, String className, ProviderRegistrations.Registrations registrations) {
    }

    /**
     * A JDK's providers.
     *
     * @param home the JDK's home
     * @param version its {@code JAVA_VERSION}
     * @param providers its providers, in the order {@code java.security} lists them
     */
    public record Jdk(Path home, String version, List<Provider> providers) {
    }

    private static final String PROVIDER = "java/security/Provider";

    private JdkProviders() {
    }

    /**
     * Reads a JDK's providers.
     *
     * @param home the JDK's home, or {@code null} for the one running
     * @param securityOverride a file of {@code java.security} properties replacing the JDK's own,
     *        or {@code null}
     * @return the providers
     * @throws IllegalArgumentException if {@code home} isn't a JDK's home, or the override file
     *         doesn't exist
     */
    public static Jdk read(Path home, Path securityOverride) {
        final Path h = home == null ? Path.of(System.getProperty("java.home")) : home;
        if (!Files.isRegularFile(h.resolve("release")) || !Files.isRegularFile(h.resolve("conf/security/java.security"))) {
            throw new IllegalArgumentException(h + " isn't a JDK's home: no release or conf/security/java.security");
        }
        if (securityOverride != null && !Files.isRegularFile(securityOverride)) {
            throw new IllegalArgumentException("No such java.security override: " + securityOverride);
        }
        try {
            final Properties release = load(h.resolve("release"));
            final String version = release.getProperty("JAVA_VERSION", "").replace("\"", "");
            final Properties security = load(h.resolve("conf/security/java.security"));
            if (securityOverride != null) {
                security.putAll(load(securityOverride));
            }
            if (home == null) {
                return read(h, version, security, FileSystems.getFileSystem(URI.create("jrt:/")));
            }
            try (FileSystem jrt = FileSystems.newFileSystem(URI.create("jrt:/"), Map.of("java.home", h.toString()))) {
                return read(h, version, security, jrt);
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static Jdk read(Path home, String version, Properties security, FileSystem jrt) throws IOException {
        // the JDK's provider classes, by module, and their names
        final Map<String, Path> classFiles = new LinkedHashMap<>();
        try (Stream<Path> modules = Files.list(jrt.getPath("/modules"))) {
            for (Path module : modules.sorted().toList()) {
                final Path info = module.resolve("module-info.class");
                if (!Files.isRegularFile(info)) {
                    continue;
                }
                final ClassModel cm = ClassFile.of().parse(Files.readAllBytes(info));
                final ModuleAttribute m = cm.findAttribute(Attributes.module()).orElse(null);
                if (m == null) {
                    continue;
                }
                for (ModuleProvideInfo p : m.provides()) {
                    if (p.provides().asInternalName().equals(PROVIDER)) {
                        for (var impl : p.providesWith()) {
                            classFiles.put(impl.asInternalName(), module.resolve(impl.asInternalName() + ".class"));
                        }
                    }
                }
            }
        }
        // java.base's providers aren't services: the JDK loads them by name. Its subclasses of Provider.
        classFiles.putAll(subclasses(jrt.getPath("/modules/java.base")));
        final Map<String, String> byName = new LinkedHashMap<>();
        for (Map.Entry<String, Path> e : classFiles.entrySet()) {
            final String name = providerName(e.getKey(), Files.readAllBytes(e.getValue()));
            if (name != null) {
                byName.putIfAbsent(name, e.getKey());
            }
        }
        final List<Provider> providers = new ArrayList<>();
        for (int n = 1; security.getProperty("security.provider." + n) != null; n++) {
            final String entry = security.getProperty("security.provider." + n).trim().split("\\s+")[0];
            final String internal = byName.containsKey(entry) ? byName.get(entry)
                    : classFiles.containsKey(entry.replace('.', '/')) ? entry.replace('.', '/') : null;
            if (internal == null) {
                providers.add(new Provider(entry, entry, null));
                continue;
            }
            // the provider's package, where its services are
            final Path pkg = classFiles.get(internal).getParent();
            final Analyzer analyzer = new Analyzer();
            analyzer.addClasses(pkg);
            providers.add(new Provider(entry, internal.replace('/', '.'), ProviderRegistrations.read(analyzer)));
        }
        return new Jdk(home, version, List.copyOf(providers));
    }

    /** The concrete subclasses of {@code Provider} in a module, internal name -> class file. */
    private static Map<String, Path> subclasses(Path module) throws IOException {
        final Map<String, String> superclass = new LinkedHashMap<>();
        final Map<String, Path> files = new LinkedHashMap<>();
        try (Stream<Path> s = Files.walk(module)) {
            for (Path f : s
                    .filter(x -> x.toString().endsWith(".class") && !x.getFileName().toString().equals("module-info.class"))
                    .sorted().toList()) {
                final ClassModel cm = ClassFile.of().parse(Files.readAllBytes(f));
                if (cm.flags().has(AccessFlag.ABSTRACT)) {
                    continue;
                }
                cm.superclass().ifPresent(sc -> superclass.put(cm.thisClass().asInternalName(), sc.asInternalName()));
                files.put(cm.thisClass().asInternalName(), f);
            }
        }
        final Map<String, Path> result = new LinkedHashMap<>();
        for (Map.Entry<String, Path> e : files.entrySet()) {
            for (String t = superclass.get(e.getKey()); t != null; t = superclass.get(t)) {
                if (t.equals(PROVIDER)) {
                    result.put(e.getKey(), e.getValue());
                    break;
                }
            }
        }
        return result;
    }

    /** The name a provider class passes to {@code Provider}'s constructor, if it's a constant. */
    private static String providerName(String internalName, byte[] classFile) {
        final Analyzer analyzer = new Analyzer();
        analyzer.addClassFile(classFile);
        for (MethodResult m : analyzer.analyze()) {
            if (!m.method().startsWith(internalName + ".<init>")) {
                continue;
            }
            for (CallSite cs : m.calls()) {
                final String name = cs.owner().equals(PROVIDER) && cs.name().equals("<init>") && cs.args().length > 0
                        ? AVal.text(cs.args()[0].single())
                        : null;
                if (name != null) {
                    return name;
                }
            }
        }
        return null;
    }

    /**
     * A JDK's vendor and version, from its {@code release} file, e.g. {@code Oracle Corporation
     * 21.0.2+13-58}: its {@code IMPLEMENTOR} and {@code JAVA_RUNTIME_VERSION}, else {@code
     * JAVA_VERSION}.
     *
     * @param home the JDK's home, or {@code null} for the one running
     * @return the description; the version alone if the file names no vendor
     * @throws UncheckedIOException if the file can't be read
     */
    public static String describe(Path home) {
        final Path h = home == null ? Path.of(System.getProperty("java.home")) : home;
        try {
            final Properties release = load(h.resolve("release"));
            final String vendor = release.getProperty("IMPLEMENTOR", "").replace("\"", "");
            final String version = release.getProperty("JAVA_RUNTIME_VERSION", release.getProperty("JAVA_VERSION", ""))
                    .replace("\"", "");
            return vendor.isEmpty() ? version : vendor + " " + version;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static Properties load(Path file) throws IOException {
        final Properties p = new Properties();
        try (InputStream in = Files.newInputStream(file)) {
            p.load(in);
        }
        return p;
    }
}
