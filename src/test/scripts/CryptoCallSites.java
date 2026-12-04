///usr/bin/env jbang "$0" "$@" ; exit $?
//JAVA 25+
//DEPS com.fasterxml.jackson.core:jackson-databind:2.18.2

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.PrintWriter;
import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassModel;
import java.lang.classfile.CodeModel;
import java.lang.classfile.Instruction;
import java.lang.classfile.MethodModel;
import java.lang.classfile.instruction.InvokeInstruction;
import java.lang.classfile.instruction.LineNumber;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Lists the call sites of crypto APIs in a distribution's JARs, from their bytecode alone, as
 * candidates for a reference CBOM (docs/reference-cbom.md): found without cryptid's specs or
 * detection, so that the review can find what cryptid misses.
 *
 * <p>A candidate is an invocation, in a class of the selected components, of a method of a class
 * in {@code javax.crypto}, {@code javax.net.ssl}, {@code java.security} (not its access control,
 * permissions, principals or certificates) or Bouncy Castle. Each is written with its component,
 * class, method, line and the API invoked, and whether a CBOM has an occurrence in that method at
 * that line, so that the review starts with what cryptid reports and what it doesn't.
 *
 * <p>Usage: {@code jbang src/test/scripts/CryptoCallSites.java SBOM DISTRIBUTION_DIR GROUP CLASS_PREFIX CBOM OUT.tsv},
 * e.g. {@code ... keycloak-26.8.2.zip.cdx.json ~/keycloak-26.8.2 org.keycloak org/keycloak/ cbom.json candidates.tsv}:
 * the JARs of the components with groupId GROUP, their classes under CLASS_PREFIX only, as some
 * bundle other libraries.
 */
public class CryptoCallSites {

    /** Owners in these packages are crypto APIs, unless excluded below. */
    static final List<String> INCLUDED = List.of("javax/crypto/", "javax/net/ssl/", "java/security/", "org/bouncycastle/");

    /** Parts of java.security that aren't cryptography. */
    static final List<String> EXCLUDED = List.of("java/security/AccessController", "java/security/AccessControlContext",
            "java/security/PrivilegedAction", "java/security/PrivilegedExceptionAction", "java/security/PrivilegedActionException",
            "java/security/Permission", "java/security/BasicPermission", "java/security/AllPermission",
            "java/security/Principal", "java/security/ProtectionDomain", "java/security/CodeSource", "java/security/Policy",
            "java/security/Guard", "java/security/SecureClassLoader", "java/security/cert/", "java/security/GeneralSecurityException",
            "java/security/NoSuchAlgorithmException", "java/security/InvalidKeyException", "java/security/KeyException");

    record Site(String component, String jar, String className, String method, int line, String api) {}

    public static void main(String[] args) throws Exception {
        if (args.length != 6) {
            System.err.println("Usage: CryptoCallSites SBOM DISTRIBUTION_DIR GROUP CLASS_PREFIX CBOM OUT.tsv");
            System.exit(2);
        }
        final ObjectMapper json = new ObjectMapper();
        final JsonNode sbom = json.readTree(Path.of(args[0]).toFile());
        final Path distribution = Path.of(args[1]);
        final String group = args[2];
        final String prefix = args[3];
        final Set<String> reported = reported(json.readTree(Path.of(args[4]).toFile()));

        final List<Site> sites = new ArrayList<>();
        final Set<String> seenJars = new HashSet<>();
        for (JsonNode c : sbom.path("components")) {
            if (!group.equals(c.path("group").asText())) {
                continue;
            }
            for (JsonNode o : c.path("evidence").path("occurrences")) {
                final String location = o.path("location").asText();
                if (!location.endsWith(".jar") || !seenJars.add(location)) {
                    continue;
                }
                scan(c.path("purl").asText(), distribution.resolve(location), location, prefix, sites);
            }
        }

        final Map<String, int[]> byApiOwner = new TreeMap<>();
        int found = 0;
        try (PrintWriter out = new PrintWriter(Files.newBufferedWriter(Path.of(args[5])))) {
            out.println("component\tjar\tclass\tmethod\tline\tapi\treported");
            for (Site s : sites) {
                final boolean r = reported.contains(key(s.component(), s.className(), s.method(), s.line()));
                if (r) {
                    found++;
                }
                final int[] counts = byApiOwner.computeIfAbsent(s.api().substring(0, s.api().indexOf('.')), k -> new int[2]);
                counts[0]++;
                if (r) {
                    counts[1]++;
                }
                out.printf("%s\t%s\t%s\t%s\t%d\t%s\t%s%n", s.component(), s.jar(), s.className(), s.method(), s.line(), s.api(), r);
            }
        }
        System.out.printf("%d call sites of crypto APIs, %d of them at a line of a method where the CBOM has an occurrence%n",
                sites.size(), found);
        byApiOwner.forEach((owner, n) -> System.out.printf("  %-60s %4d  reported %4d%n", owner, n[0], n[1]));
    }

    /** The invocations of crypto APIs in a JAR's classes under a prefix, with their lines. */
    static void scan(String component, Path jar, String location, String prefix, List<Site> sites) throws Exception {
        try (ZipFile zip = new ZipFile(jar.toFile())) {
            for (ZipEntry e : zip.stream().toList()) {
                if (!e.getName().endsWith(".class") || !e.getName().startsWith(prefix) || e.getName().startsWith("META-INF/")) {
                    continue;
                }
                final ClassModel cm = ClassFile.of().parse(zip.getInputStream(e).readAllBytes());
                final String className = cm.thisClass().asInternalName().replace('/', '.');
                for (MethodModel m : cm.methods()) {
                    final CodeModel code = m.code().orElse(null);
                    if (code == null) {
                        continue;
                    }
                    final String method = m.methodName().stringValue() + m.methodType().stringValue();
                    int line = 0;
                    for (var element : code) {
                        if (element instanceof LineNumber ln) {
                            line = ln.line();
                        } else if (element instanceof InvokeInstruction inv) {
                            final String owner = inv.owner().asInternalName();
                            if (isApi(owner)) {
                                sites.add(new Site(component, location, className, method, line,
                                        owner.replace('/', '.') + "#" + inv.name().stringValue() + inv.type().stringValue()));
                            }
                        }
                    }
                }
            }
        }
    }

    static boolean isApi(String owner) {
        return INCLUDED.stream().anyMatch(owner::startsWith) && EXCLUDED.stream().noneMatch(owner::startsWith);
    }

    /** The CBOM's occurrences as keys: component, class, method and line. */
    static Set<String> reported(JsonNode cbom) {
        final Set<String> keys = new HashSet<>();
        for (JsonNode c : cbom.path("components")) {
            for (JsonNode o : c.path("evidence").path("occurrences")) {
                final String symbol = o.path("symbol").asText();
                final int hash = symbol.indexOf('#');
                if (hash < 0 || !o.has("line")) {
                    continue;
                }
                // the location starts with the artifact's path, group/artifact/version
                final String[] p = o.path("location").asText().split("/", 4);
                if (p.length < 4) {
                    continue;
                }
                keys.add(p[0] + ":" + p[1] + ":" + p[2] + "|" + symbol.substring(0, hash) + "|" + symbol.substring(hash + 1) + "|"
                        + o.path("line").asInt());
            }
        }
        return keys;
    }

    static String key(String purl, String className, String method, int line) {
        // pkg:maven/group/artifact@version?...
        final String core = purl.substring("pkg:maven/".length()).replaceFirst("\\?.*", "");
        final String[] ga = core.substring(0, core.indexOf('@')).split("/");
        return ga[0] + ":" + ga[1] + ":" + core.substring(core.indexOf('@') + 1) + "|" + className + "|" + method + "|" + line;
    }
}
