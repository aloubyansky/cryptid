package io.github.aloubyansky.cryptid.scan;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;

import org.jboss.logging.Logger;

import io.github.aloubyansky.cryptid.bytecode.Analyzer;
import io.github.aloubyansky.cryptid.bytecode.Hierarchy;
import io.github.aloubyansky.cryptid.bytecode.JarCache;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.Registry;
import io.github.aloubyansky.cryptid.spec.RegistryNames;

/**
 * The names of the specs' registries, read from the bytecode of the analyzed artifacts: for each
 * registry, from the copy of its class the scanned JAR sees, whatever artifact it's in, e.g.
 * xmlsec's {@code JCEMapper} in xmlsec or shaded into another JAR. Each copy is read once per run.
 */
public final class RegistryTables {

    private static final Logger log = Logger.getLogger(RegistryTables.class);

    private final Map<String, Registry> registries;
    private final Hierarchy hierarchy;
    private final Function<String, Path> jars;
    private final JarCache jarCache;
    private final ServiceNames services;
    /** artifact path and table -> names */
    private final Map<String, Map<String, String>> read = new ConcurrentHashMap<>();

    /**
     * Reads registries from a run's artifacts.
     *
     * @param registries the specs' registries, by table name
     * @param hierarchy the class table
     * @param jars the JAR of an artifact, by artifact path; {@code null} if not analyzed
     * @param jarCache the JAR cache
     * @param services the names of JCA services the providers register, the same for every artifact
     */
    public RegistryTables(Map<String, Registry> registries, Hierarchy hierarchy, Function<String, Path> jars, JarCache jarCache,
            ServiceNames services) {
        this.services = services;
        this.registries = registries;
        this.hierarchy = hierarchy;
        this.jars = jars;
        this.jarCache = jarCache;
    }

    /**
     * The registries' names as an artifact sees the analyzed classes.
     *
     * @param view the class table from the artifact's point of view
     * @return the names
     */
    public RegistryNames of(Hierarchy.View view) {
        return new RegistryNames() {
            @Override
            public Map<String, String> table(String table) {
                final Registry r = registries.get(table);
                if (r == null) {
                    return Map.of();
                }
                final String artifact = view.artifactOf(owner(r.map()));
                final Path jar = artifact == null ? null : jars.apply(artifact);
                if (jar == null) {
                    return Map.of();
                }
                return read.computeIfAbsent(artifact + "#" + table, k -> {
                    final Map<String, String> names = read(jar, r);
                    log.infof("Read %d names of %s from %s", names.size(), table, artifact);
                    return names;
                });
            }

            @Override
            public List<String> registered(String type, String name) {
                return services.of(type, name);
            }
        };
    }

    private Map<String, String> read(Path jar, Registry r) {
        final Analyzer analyzer = new Analyzer();
        analyzer.addJar(jar, jarCache);
        final List<String> fields = new ArrayList<>(List.of(field(r.name())));
        if (r.keySize() != null) {
            fields.add(field(r.keySize()));
        }
        final Map<String, String> names = new TreeMap<>();
        analyzer.readRegistry(field(r.map()), fields).forEach((key, row) -> {
            final String name = single(row.get(field(r.name())));
            if (name == null || name.isEmpty()) {
                return;
            }
            final String size = r.keySize() == null ? null : single(row.get(field(r.keySize())));
            names.put(String.valueOf(key), format(name, size, r.keySizeIn()));
        });
        names.putAll(r.corrections());
        return Collections.unmodifiableMap(names);
    }

    /**
     * A registered name in the translators' format: with the key size after the algorithm, e.g.
     * {@code AES_128/CBC/ISO10126Padding} or {@code AESWrap_128}, for the algorithms listed.
     */
    static String format(String name, String keySize, List<String> keySizeIn) {
        final int slash = name.indexOf('/');
        final String algorithm = slash < 0 ? name : name.substring(0, slash);
        if (keySize == null || keySize.equals("0") || !keySizeIn.contains(algorithm)) {
            return name;
        }
        return algorithm + "_" + keySize + (slash < 0 ? "" : name.substring(slash));
    }

    /** The one constant of a field, or {@code null} if it has none or several. */
    private static String single(Set<Object> values) {
        return values == null || values.size() != 1 ? null : String.valueOf(values.iterator().next());
    }

    /** {@code binary.Class.field} -> the class's internal name. */
    private static String owner(String member) {
        return member.substring(0, member.lastIndexOf('.')).replace('.', '/');
    }

    /** {@code binary.Class.field} -> {@code internal/Class.field}, as the analyzer keys fields. */
    private static String field(String member) {
        final int dot = member.lastIndexOf('.');
        return owner(member) + member.substring(dot);
    }
}
