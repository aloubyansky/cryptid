package io.github.aloubyansky.cryptid.bytecode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import io.smallrye.classfile.ClassFile;
import io.smallrye.classfile.constantpool.ClassEntry;
import io.smallrye.classfile.constantpool.PoolEntry;
import io.smallrye.classfile.constantpool.Utf8Entry;

/**
 * The classes of the value analysis depend on each other one way (D29 in {@code
 * docs/design-modelling.md}): each can be read, and changed, knowing those below it only.
 */
class DependencyDirectionTest {

    /** Those that are one thing in several classes. */
    private static final Set<Set<String>> TOGETHER = Set.of(
            // a value, or that it isn't known, the sites it's passed at and the way it came down
            Set.of("Arg", "Gap", "Hit", "Lookup", "Route", "Site"),
            // what's known at an instruction, and where the sides of a branch meet
            Set.of("Frame", "MeetingPoints"));

    /** What follows values between methods, per question. */
    private static final Set<String> FOLLOWING = Set.of("CallResolver", "CallerWalk", "Callers", "DemandCallIndex",
            "Evaluation", "Flow", "GivenValues", "MethodInputResolver", "ObjectCalls");

    /** What's asked by it, and works that out. */
    private static final List<String> BELOW = List.of("Facts", "Rounds", "FieldsApart", "KeptResults",
            "Analyzer", "StoresAtCalls", "ProgramHeap");

    private static final String PACKAGE = Analyzer.class.getPackageName().replace('.', '/') + "/";
    private static final Pattern NAMED = Pattern.compile(Pattern.quote(PACKAGE) + "(\\w+)");

    /** Class -> those of the package it refers to, nested ones taken for the class they're in. */
    private static final Map<String, Set<String>> USES = new TreeMap<>();

    @BeforeAll
    static void read() throws IOException, URISyntaxException {
        final Path classes = Path.of(Analyzer.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        try (Stream<Path> files = Files.list(classes.resolve(PACKAGE))) {
            for (Path p : files.filter(f -> f.toString().endsWith(".class")).toList()) {
                final String file = p.getFileName().toString();
                final String name = file.replaceAll("(\\$.*)?\\.class$", "");
                final Set<String> uses = USES.computeIfAbsent(name, k -> new TreeSet<>());
                for (PoolEntry e : ClassFile.of().parse(p).constantPool()) {
                    // descriptors and signatures name types without a class entry
                    final String text = e instanceof ClassEntry c ? c.asInternalName()
                            : e instanceof Utf8Entry u ? u.stringValue() : "";
                    final Matcher m = NAMED.matcher(text);
                    while (m.find()) {
                        uses.add(m.group(1).replaceAll("\\$.*", ""));
                    }
                }
                uses.remove(name);
            }
        }
    }

    @Test
    void noCircles() {
        final Set<Set<String>> circles = new HashSet<>();
        for (String c : USES.keySet()) {
            final Set<String> circle = new TreeSet<>();
            for (String d : reachable(c)) {
                if (d.equals(c) || reachable(d).contains(c)) {
                    circle.add(d);
                }
            }
            if (circle.size() > 1) {
                circles.add(circle);
            }
        }
        assertEquals(TOGETHER, circles);
    }

    @Test
    void factsDontKnowWhoFollowsThem() {
        for (String c : BELOW) {
            assertTrue(USES.containsKey(c), c);
            final Set<String> up = new TreeSet<>(reachable(c));
            up.retainAll(FOLLOWING);
            assertEquals(Set.of(), up, c);
        }
    }

    /** The classes a class depends on, through others too. */
    private static Set<String> reachable(String from) {
        final Set<String> result = new HashSet<>();
        add(from, result);
        return result;
    }

    private static void add(String from, Set<String> to) {
        for (String c : USES.getOrDefault(from, Set.of())) {
            if (to.add(c)) {
                add(c, to);
            }
        }
    }
}
