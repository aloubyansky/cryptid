///usr/bin/env jbang "$0" "$@" ; exit $?
//JAVA 25+
//DEPS com.fasterxml.jackson.core:jackson-databind:2.18.2

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.PrintWriter;
import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassModel;
import java.lang.classfile.constantpool.MemberRefEntry;
import java.lang.classfile.constantpool.MethodRefEntry;
import java.lang.classfile.constantpool.InterfaceMethodRefEntry;
import java.lang.classfile.constantpool.PoolEntry;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Compares a CBOM with the crypto API calls in the bytecode of its SBOM's JARs.
 *
 * <p>Reads the constant pool of every class of every Maven JAR in the SBOM (the local repository's
 * copies, as cryptid resolved them) for references to JCA and JSSE factory methods, then reports,
 * per API, how many classes reference it and how many of those have no occurrence in the CBOM at
 * all. A class without an occurrence isn't necessarily a miss: the algorithm may be chosen, and
 * reported, in another class that passes it in. Used for docs/wildfly-benchmark.md.
 *
 * <p>Usage: {@code jbang src/test/scripts/CryptoApiRefs.java SBOM CBOM [M2_REPO] [MISSED_OUT.tsv]}
 */
public class CryptoApiRefs {

    /** API methods looked for, by owner's internal name. */
    static final Map<String, Set<String>> API = Map.ofEntries(
            Map.entry("javax/crypto/Cipher", Set.of("getInstance")),
            Map.entry("javax/crypto/Mac", Set.of("getInstance")),
            Map.entry("javax/crypto/KeyGenerator", Set.of("getInstance")),
            Map.entry("javax/crypto/KeyAgreement", Set.of("getInstance")),
            Map.entry("javax/crypto/SecretKeyFactory", Set.of("getInstance")),
            Map.entry("javax/crypto/spec/SecretKeySpec", Set.of("<init>")),
            Map.entry("javax/crypto/spec/PBEKeySpec", Set.of("<init>")),
            Map.entry("java/security/MessageDigest", Set.of("getInstance")),
            Map.entry("java/security/Signature", Set.of("getInstance")),
            Map.entry("java/security/KeyPairGenerator", Set.of("getInstance")),
            Map.entry("java/security/KeyFactory", Set.of("getInstance")),
            Map.entry("java/security/KeyStore", Set.of("getInstance", "getDefaultType")),
            Map.entry("java/security/SecureRandom", Set.of("getInstance", "<init>", "getInstanceStrong")),
            Map.entry("java/security/AlgorithmParameters", Set.of("getInstance")),
            Map.entry("java/security/cert/CertificateFactory", Set.of("getInstance")),
            Map.entry("javax/net/ssl/SSLContext", Set.of("getInstance", "getDefault")),
            Map.entry("javax/net/ssl/KeyManagerFactory", Set.of("getInstance")),
            Map.entry("javax/net/ssl/TrustManagerFactory", Set.of("getInstance")),
            Map.entry("javax/security/sasl/Sasl", Set.of("createSaslClient", "createSaslServer")),
            Map.entry("org/ietf/jgss/GSSManager", Set.of("getInstance")));

    /** The APIs cryptid has specs for; the others are reported as having none. */
    static final Set<String> MODELED = Set.of(
            "java.security.MessageDigest#getInstance", "javax.crypto.Cipher#getInstance", "javax.crypto.Mac#getInstance",
            "java.security.Signature#getInstance", "java.security.KeyFactory#getInstance",
            "javax.crypto.KeyGenerator#getInstance", "java.security.KeyPairGenerator#getInstance",
            "javax.crypto.SecretKeyFactory#getInstance", "javax.crypto.KeyAgreement#getInstance",
            "javax.net.ssl.SSLContext#getInstance", "javax.crypto.spec.SecretKeySpec#<init>", "javax.crypto.spec.PBEKeySpec#<init>");

    static final Pattern MAVEN_PURL = Pattern.compile("pkg:maven/([^/]+)/([^@]+)@([^?#]+)(?:\\?([^#]*))?.*");

    /** A JAR of the SBOM: its path in occurrence locations, {@code groupId/artifactId/version[/classifier]}, and its file. */
    record Jar(String artifactPath, Path file) {}

    public static void main(String[] args) throws IOException {
        if (args.length < 2) {
            System.err.println("Usage: CryptoApiRefs SBOM CBOM [M2_REPO] [MISSED_OUT.tsv]");
            System.exit(2);
        }
        final ObjectMapper json = new ObjectMapper();
        final Path m2 = args.length > 2 ? Path.of(args[2]) : Path.of(System.getProperty("user.home"), ".m2", "repository");
        final Set<String> covered = occurrenceClasses(json.readTree(Path.of(args[1]).toFile()));

        final Map<String, Integer> total = new HashMap<>();
        final Map<String, Integer> none = new HashMap<>();
        final List<String> missed = new ArrayList<>();
        for (Jar jar : jars(json.readTree(Path.of(args[0]).toFile()), m2)) {
            try (ZipFile zip = new ZipFile(jar.file().toFile())) {
                for (ZipEntry e : zip.stream().toList()) {
                    if (!e.getName().endsWith(".class") || e.getName().startsWith("META-INF/versions/")) {
                        continue;
                    }
                    final ClassModel cm;
                    try {
                        cm = ClassFile.of().parse(zip.getInputStream(e).readAllBytes());
                    } catch (IllegalArgumentException malformed) {
                        continue;
                    }
                    final String cls = cm.thisClass().asInternalName().replace('/', '.');
                    final boolean hasOccurrence = covered.contains(jar.artifactPath() + "\t" + cls)
                            || covered.contains(jar.artifactPath() + "\t" + outer(cls));
                    for (String ref : apiRefs(cm)) {
                        total.merge(ref, 1, Integer::sum);
                        if (MODELED.contains(ref) && !hasOccurrence) {
                            none.merge(ref, 1, Integer::sum);
                            missed.add(jar.artifactPath() + "\t" + cls + "\t" + ref);
                        }
                    }
                }
            }
        }

        System.out.printf("%-52s %8s %14s%n", "API", "classes", "no occurrence");
        total.keySet().stream()
                .sorted(Comparator.comparing((String r) -> !MODELED.contains(r)).thenComparing(r -> -total.get(r)).thenComparing(r -> r))
                .forEach(r -> System.out.printf("%-52s %8d %14s%n", r, total.get(r),
                        MODELED.contains(r) ? String.valueOf(none.getOrDefault(r, 0)) : "(no spec)"));
        if (args.length > 3) {
            try (PrintWriter w = new PrintWriter(Files.newBufferedWriter(Path.of(args[3])))) {
                missed.forEach(w::println);
            }
        }
    }

    /** The listed API methods a class's constant pool references, as {@code owner#name} with dots. */
    static Set<String> apiRefs(ClassModel cm) {
        final Set<String> refs = new TreeSet<>();
        for (PoolEntry e : cm.constantPool()) {
            if (e instanceof MethodRefEntry || e instanceof InterfaceMethodRefEntry) {
                final MemberRefEntry m = (MemberRefEntry) e;
                final String owner = m.owner().asInternalName();
                final String name = m.name().stringValue();
                if (API.getOrDefault(owner, Set.of()).contains(name)) {
                    refs.add(owner.replace('/', '.') + "#" + name);
                }
            }
        }
        return refs;
    }

    /** The artifact and class of every occurrence in the CBOM, as {@code artifactPath\tclass}, outer classes too. */
    static Set<String> occurrenceClasses(JsonNode cbom) {
        final Set<String> result = new HashSet<>();
        for (JsonNode c : cbom.path("components")) {
            for (JsonNode o : c.path("evidence").path("occurrences")) {
                final String[] location = o.path("location").asText().split("/");
                if (location.length < 3) {
                    continue;
                }
                final String artifactPath = location[0] + "/" + location[1] + "/" + location[2];
                final String cls = o.path("symbol").asText().split("#", 2)[0];
                result.add(artifactPath + "\t" + cls);
                result.add(artifactPath + "\t" + outer(cls));
            }
        }
        return result;
    }

    /** The distinct Maven JARs of the SBOM, top-level and nested, found in the local repository. */
    static List<Jar> jars(JsonNode sbom, Path m2) {
        final List<JsonNode> components = new ArrayList<>();
        sbom.path("components").forEach(c -> {
            components.add(c);
            c.path("components").forEach(components::add);
        });
        final Map<String, Jar> jars = new LinkedHashMap<>();
        for (JsonNode c : components) {
            final Matcher m = MAVEN_PURL.matcher(c.path("purl").asText());
            if (!m.matches()) {
                continue;
            }
            final String g = m.group(1), a = m.group(2), v = m.group(3);
            final Map<String, String> qualifiers = new TreeMap<>();
            if (m.group(4) != null) {
                for (String q : m.group(4).split("&")) {
                    final int eq = q.indexOf('=');
                    if (eq > 0) {
                        qualifiers.put(q.substring(0, eq), q.substring(eq + 1));
                    }
                }
            }
            final String type = qualifiers.getOrDefault("type", "jar");
            if (!type.equals("jar") && !type.equals("bundle")) {
                continue;
            }
            final String classifier = qualifiers.get("classifier");
            final Path file = m2.resolve(g.replace('.', '/')).resolve(a).resolve(v)
                    .resolve(a + "-" + v + (classifier == null ? "" : "-" + classifier) + ".jar");
            final String artifactPath = g + "/" + a + "/" + v + (classifier == null ? "" : "/" + classifier);
            if (Files.exists(file)) {
                jars.putIfAbsent(artifactPath, new Jar(artifactPath, file));
            }
        }
        return new ArrayList<>(jars.values());
    }

    static String outer(String cls) {
        final int dollar = cls.indexOf('$');
        return dollar < 0 ? cls : cls.substring(0, dollar);
    }
}
