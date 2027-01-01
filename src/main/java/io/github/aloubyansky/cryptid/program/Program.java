package io.github.aloubyansky.cryptid.program;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Predicate;

import org.jboss.logging.Logger;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.InputArtifact;
import io.github.aloubyansky.cryptid.util.Parallel;
import io.smallrye.classfile.ClassModel;

/**
 * The analyzed program, read from the artifacts' class files without interpreting them: its
 * classes, the calls between their methods, and each artifact as it sees them.
 *
 * <p>
 * Methods are identified by the ids of {@link #graph}, one per copy of a class.
 *
 * <p>
 * Thread-safe. Holds the artifacts' JARs open until closed; what was read stays usable after.
 */
public final class Program implements AutoCloseable {

    private static final Logger log = Logger.getLogger(Program.class);

    /** An analyzed artifact, as it sees the program. */
    public static final class Artifact {

        private final InputArtifact input;
        private final Hierarchy.View view;
        private final ArtifactDeclarations declarations;

        private Artifact(InputArtifact input, Hierarchy.View view, ArtifactDeclarations declarations) {
            this.input = input;
            this.view = view;
            this.declarations = declarations;
        }

        /**
         * The artifact's coordinates.
         *
         * @return the coordinates
         */
        public ArtifactCoordinates coordinates() {
            return input.coordinates();
        }

        /**
         * The path naming the artifact in the class table and the call graph.
         *
         * @return the path, e.g. {@code org.acme/app/1.0}
         */
        public String path() {
            return input.coordinates().path();
        }

        /**
         * The artifact's JAR.
         *
         * @return the JAR
         */
        public Path jar() {
            return input.jar();
        }

        /**
         * Whether the artifact is the application's own, searched for entry points.
         *
         * @return {@code true} if it is
         */
        public boolean application() {
            return input.application();
        }

        /**
         * The classes as the artifact sees them. Where copies of a class differ, it sees its own,
         * then its dependencies', transitively and breadth first in the order they are listed, and
         * then the first artifact's in the order of the analysis.
         *
         * @return the view
         */
        public Hierarchy.View view() {
            return view;
        }

        /**
         * The classes as the artifact sees them, and the JDK's, for matching specs.
         *
         * @return new types, keeping the supertypes they look up
         */
        public Types types() {
            return Types.of(view);
        }

        /**
         * What the artifact declares that entry points, instantiation and availability need.
         *
         * @return the declarations; {@link ArtifactDeclarations#NONE} if it couldn't be read
         */
        public ArtifactDeclarations declarations() {
            return declarations;
        }

        @Override
        public String toString() {
            return path();
        }
    }

    private final JarCache jars;
    private final Set<String> classNames;
    private final Hierarchy classes;
    private final Calls calls;
    private final CallGraph graph;
    /** In the order of the analysis. */
    private final List<Artifact> artifacts;
    /** Of artifacts differing in their type only, which have one path, the last. */
    private final Map<String, Artifact> byPath;
    /** What each JAR's classes declare and their methods do; none for a JAR that couldn't be read. */
    private final Map<Path, JarIndex> indexes;
    /** The JARs of {@link #index}, in the order of the analysis. */
    private final List<Path> indexed;
    /** The indexes as one, of a class with several copies the first's. */
    private final JarIndex index;

    private Program(JarCache jars, Set<String> classNames, Hierarchy classes, CallGraph graph, List<Artifact> artifacts,
            Map<String, Artifact> byPath, Map<Path, JarIndex> indexes) {
        this.jars = jars;
        this.classNames = classNames;
        this.classes = classes;
        this.calls = new Calls(classes);
        this.graph = graph;
        this.artifacts = List.copyOf(artifacts);
        this.byPath = byPath;
        this.indexes = indexes;
        this.indexed = artifacts.stream().map(Artifact::jar).distinct().filter(indexes::containsKey).toList();
        this.index = indexed.isEmpty() ? new JarIndex.Builder(new Names()).build()
                : JarIndex.of(indexed.stream().map(indexes::get).toList());
    }

    /**
     * Reads a program. An artifact that can't be read is logged, and has no classes or
     * declarations.
     *
     * @param inputs the artifacts, with distinct coordinates, in the order of the analysis
     * @param annotationTypes the annotation types declarations are wanted for, binary names; the
     *        application's artifacts declare all their classes and methods
     * @param parallel reads the artifacts
     * @return the program, to be closed
     * @throws IOException if reading is interrupted
     */
    public static Program read(List<InputArtifact> inputs, Set<String> annotationTypes, Parallel parallel) throws IOException {
        final JarCache jars = new JarCache();
        try {
            return read(inputs, annotationTypes, parallel, jars);
        } catch (IOException | RuntimeException | Error e) {
            jars.close();
            throw e;
        }
    }

    /** Reads a program with a JAR cache, which the program closes. */
    static Program read(List<InputArtifact> inputs, Set<String> annotationTypes, Parallel parallel, JarCache jars)
            throws IOException {
        final long t0 = System.currentTimeMillis();
        final Set<String> classNames = new HashSet<>();
        for (Path jar : inputs.stream().map(InputArtifact::jar).distinct().toList()) {
            // an unreadable JAR fails its own scan, not the whole analysis
            try {
                classNames.addAll(jars.classNames(jar));
            } catch (RuntimeException e) {
                log.warnf("Can't read %s: %s", jar, e.getMessage());
            }
        }
        final Hierarchy classes = new Hierarchy(inputs.stream().map(a -> a.coordinates().path()).toList());
        final CallGraph calls = new CallGraph(classNames, classes);
        final Names names = new Names();
        final Map<Path, JarIndex> indexes = new ConcurrentHashMap<>();
        final Predicate<String> known = c -> classNames.contains(c) || Types.isJdkClass(c);
        final List<ArtifactDeclarations> declared = parallel.apply(inputs, a -> {
            try {
                return read(a, annotationTypes, known, jars, names, indexes, classes, calls);
            } catch (Exception | LinkageError e) {
                log.warnf(e, "Failed to read %s", a.coordinates());
                return ArtifactDeclarations.NONE;
            }
        }, "Read");

        final Map<ArtifactCoordinates, InputArtifact> byCoordinates = new HashMap<>();
        inputs.forEach(a -> byCoordinates.put(a.coordinates(), a));
        final List<Artifact> artifacts = new ArrayList<>(inputs.size());
        final Map<String, Artifact> byPath = new HashMap<>();
        for (int i = 0; i < inputs.size(); i++) {
            final InputArtifact input = inputs.get(i);
            final Artifact a = new Artifact(input, classes.view(preference(input, byCoordinates)), declared.get(i));
            artifacts.add(a);
            byPath.put(a.path(), a);
        }
        final BitSet declaredFields = new BitSet();
        indexes.values().forEach(ix -> ix.declaredFields(declaredFields));
        final Predicate<String> isDeclared = f -> {
            final int id = names.find(f);
            return id >= 0 && declaredFields.get(id);
        };
        final Set<Path> named = new HashSet<>();
        for (Artifact a : artifacts) {
            if (!named.add(a.jar())) {
                continue; // artifacts differing in their type only have one JAR
            }
            indexes.computeIfPresent(a.jar(),
                    (jar, ix) -> ix.withFieldsDeclared(declaredFields::get, new Fields(a.view()::get, isDeclared)));
        }
        // each artifact's calls reach the copies of classes it sees, as spec matching does
        calls.finish(path -> byPath.get(path).view(), (path, field) -> {
            // none if the last artifact with this path can't be read, while another could: named as in the code then
            final JarIndex index = indexes.get(byPath.get(path).jar());
            final String name = names.name(index == null ? field : index.declaredField(field));
            return name.substring(0, name.indexOf('.'));
        });
        log.infof("Read %d classes in %d ms, %d of them in several artifacts with different contents; call graph: %d methods,"
                + " %d calls (%d through method handles), %d instantiations",
                classNames.size(), System.currentTimeMillis() - t0, classes.ambiguousClasses(), calls.methodCount(),
                calls.edgeCount(), calls.handleEdgeCount(), calls.instantiationCount());
        return new Program(jars, Collections.unmodifiableSet(classNames), classes, calls, artifacts, byPath, indexes);
    }

    /** Records an artifact's classes and calls, in one walk over its code, and returns what it declares. */
    private static ArtifactDeclarations read(InputArtifact artifact, Set<String> annotationTypes, Predicate<String> known,
            JarCache jars, Names names, Map<Path, JarIndex> indexes, Hierarchy classes, CallGraph calls) {
        final Path jar = artifact.jar();
        final JarIndex.Builder builder = new JarIndex.Builder(names);
        final List<MethodFacts> facts = new ArrayList<>();
        final List<ClassDeclaration> declarations = new ArrayList<>();
        final MissingReferences missing = new MissingReferences(known);
        RuntimeException undeclared = null;
        for (String entry : jars.classNames(jar).stream().sorted().toList()) {
            final ClassModel cm = JarModels.parse(jars.read(jar, entry));
            if (cm == null || builder.hasClass(cm.thisClass().asInternalName())) {
                continue;
            }
            builder.add(cm, entry, facts);
            try {
                final ClassDeclaration d = Declarations.of(cm, annotationTypes::contains, artifact.application());
                if (d != null) {
                    declarations.add(d);
                }
                missing.add(cm);
            } catch (RuntimeException e) {
                // e.g. a malformed annotation: the code can be analyzed all the same
                undeclared = e;
            }
        }
        // recorded once all is read: a JAR with code that can't be read must not be in the class table
        final JarIndex index = builder.build();
        final String path = artifact.coordinates().path();
        classes.add(path, index.classInfos());
        classes.addLambdas(index.lambdas());
        calls.addMethods(path, facts);
        indexes.put(jar, index);
        if (undeclared != null) {
            throw undeclared;
        }
        return new ArtifactDeclarations(declarations, jars.services(jar), jars.mainClass(jar),
                missing.found(builder::hasClass));
    }

    /**
     * The artifacts whose copy of a class an artifact prefers, where copies differ: its own, then
     * its dependencies, transitively and breadth first in the order they are listed.
     *
     * @param a the artifact
     * @param byCoordinates the analyzed artifacts
     * @return artifact paths, the artifact's own first
     */
    static List<String> preference(InputArtifact a, Map<ArtifactCoordinates, InputArtifact> byCoordinates) {
        final Set<ArtifactCoordinates> visited = new LinkedHashSet<>();
        visited.add(a.coordinates());
        a.dependencies().ifPresent(direct -> {
            final Deque<ArtifactCoordinates> todo = new ArrayDeque<>(direct);
            while (!todo.isEmpty()) {
                final ArtifactCoordinates next = todo.pop();
                if (visited.add(next)) {
                    final InputArtifact dep = byCoordinates.get(next);
                    if (dep != null) {
                        dep.dependencies().ifPresent(todo::addAll);
                    }
                }
            }
        });
        return visited.stream().filter(byCoordinates::containsKey).map(ArtifactCoordinates::path).toList();
    }

    /**
     * The artifacts.
     *
     * @return the artifacts, in the order of the analysis
     */
    public List<Artifact> artifacts() {
        return artifacts;
    }

    /**
     * Returns an artifact.
     *
     * @param path the artifact's path, as the class table and the call graph name it
     * @return the artifact, or {@code null} if it isn't analyzed
     */
    public Artifact artifact(String path) {
        return byPath.get(path);
    }

    /**
     * The names of the artifacts' classes, also of those that couldn't be read.
     *
     * @return internal names, unmodifiable
     */
    public Set<String> classNames() {
        return classNames;
    }

    /**
     * The class table.
     *
     * @return the classes of all artifacts, complete
     */
    public Hierarchy classes() {
        return classes;
    }

    /**
     * Which method a call runs, and which calls may run a method.
     *
     * @return the rules, over the class table
     */
    public Calls calls() {
        return calls;
    }

    /**
     * The calls between the methods of all artifacts, whose ids identify methods.
     *
     * @return the call graph, finished
     */
    public CallGraph graph() {
        return graph;
    }

    /**
     * The artifacts' JARs.
     *
     * @return the JARs, open until the program is closed
     */
    public JarCache jars() {
        return jars;
    }

    /**
     * Whether a JAR could be read.
     *
     * @param jar an artifact's JAR
     * @return {@code true} if it has {@link #models(Path)}
     */
    public boolean isRead(Path jar) {
        return indexes.containsKey(jar);
    }

    /**
     * The classes of an artifact's JAR for interpreting their methods, over what was recorded when
     * the program was read: no class file is read again before one of its methods is interpreted.
     *
     * @param jar an artifact's JAR
     * @return new models, for one user, which isn't thread-safe
     * @throws IllegalStateException if the JAR couldn't be read
     */
    public JarModels models(Path jar) {
        final JarIndex index = indexes.get(jar);
        if (index == null) {
            throw new IllegalStateException(jar + " couldn't be read");
        }
        return new JarModels(index, List.of(jar), jars, calls);
    }

    /**
     * The classes of all artifacts that could be read for interpreting their methods, as {@link
     * #models(Path)} gives one's. Of a class with several copies it's the first artifact's in the
     * order of the analysis.
     *
     * @return new models, for one user, which isn't thread-safe
     */
    public JarModels models() {
        return new JarModels(index, indexed, jars, calls);
    }

    /** Closes the artifacts' JARs. */
    @Override
    public void close() {
        jars.close();
    }
}
