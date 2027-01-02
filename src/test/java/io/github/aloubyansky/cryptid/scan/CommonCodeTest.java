package io.github.aloubyansky.cryptid.scan;

import static io.github.aloubyansky.cryptid.scan.BytecodeScannerTest.bom;
import static io.github.aloubyansky.cryptid.scan.BytecodeScannerTest.coords;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Property;
import org.cyclonedx.model.component.evidence.Occurrence;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.TestJars;
import io.github.aloubyansky.cryptid.program.JarCache;

/**
 * What code of any program commonly does with algorithm names and crypto objects, one short example
 * each: what the applications the CBOMs are checked on use little may be all another program does. A
 * mechanism of the value analysis none of those needs is shown here to be needed; a disabled test
 * is what isn't followed yet.
 */
class CommonCodeTest {

    private static final String LIBRARY = """
            package org.lib;
            public class Names {
                public static String hash = "SHA-384";
                public static Spec strong() { return new Spec("SHA3-512"); }
                public static class Spec {
                    private final String alg;
                    public Spec(String alg) { this.alg = alg; }
                    public String alg() { return alg; }
                }
                public abstract static class Base {
                    protected String alg;
                    public final String alg() { return alg; }
                }
                public abstract static class Fluent {
                    public final Fluent fluent() { return this; }
                    public abstract String alg();
                }
            }
            """;

    @TempDir
    Path tmp;

    @Test
    void builder() throws Exception {
        // each builder with its own name, and the label of one that makes no digest isn't one
        assertAssets(List.of("SHA-256 in made", "SHA3-256 in asked"),
                """
                        static class Builder {
                            private String alg;
                            Builder alg(String alg) { this.alg = alg; return this; }
                            Builder salted() { return this; }
                            MessageDigest build() throws Exception { return MessageDigest.getInstance(alg); }
                            String alg() { return alg; }
                        }
                        static void made() throws Exception { new Builder().alg("SHA-256").salted().build(); }
                        static void asked() throws Exception { MessageDigest.getInstance(new Builder().alg("SHA3-256").salted().alg()); }
                        static void label() { System.out.println(new Builder().alg("MD5").salted().alg()); }
                        """);
    }

    @Test
    void readInTheMethodStoringIt() throws Exception {
        // stores are applied once the method is interpreted, which it then is again
        assertAssets(List.of("SHA-256 in field", "SHA-384 in array", "SHA-512 in map"), """
                static String alg;
                static void field() throws Exception { alg = "SHA-256"; MessageDigest.getInstance(alg); }
                static void array() throws Exception {
                    String[] algs = new String[1];
                    algs[0] = "SHA-384";
                    MessageDigest.getInstance(algs[0]);
                }
                static void map() throws Exception {
                    java.util.Map<String, Md> digests = new java.util.HashMap<>();
                    digests.put("strong", new Md("SHA-512"));
                    MessageDigest.getInstance(digests.get("strong").alg);
                }
                static final class Md {
                    final String alg;
                    Md(String alg) { this.alg = alg; }
                }
                """);
    }

    @Test
    void nameStoredIntoAnInheritedField() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), """
                static abstract class Base {
                    protected String alg;
                    final String alg() { return alg; }
                }
                static class Strong extends Base { Strong() { alg = "SHA-256"; } }
                static void digest() throws Exception { MessageDigest.getInstance(new Strong().alg()); }
                """);
    }

    @Test
    void nameInAnInheritedStaticField() throws Exception {
        // of a class of another JAR, and of an interface
        assertAssets(List.of("SHA-256 in ofAnInterface", "SHA-384 in ofAClass"), """
                interface Algorithms { String STRONG = String.valueOf("SHA-256"); }
                static class Own implements Algorithms { }
                static class Named extends Names { }
                static void ofAClass() throws Exception { MessageDigest.getInstance(Named.hash); }
                static void ofAnInterface() throws Exception { MessageDigest.getInstance(Own.STRONG); }
                """);
    }

    @Test
    void namesSiblingsPassTheirSuperclass() throws Exception {
        assertAssets(List.of("SHA-256 in <init>"), """
                static abstract class Named {
                    protected final String alg;
                    Named(String alg) { this.alg = alg; }
                }
                static class Digest extends Named {
                    Digest() { super("SHA-256"); }
                    void digest() throws Exception { MessageDigest.getInstance(alg); }
                }
                static class Label extends Named {
                    Label() { super("MD5"); }
                    void print() { System.out.println(alg); }
                }
                static void use() throws Exception { new Digest().digest(); new Label().print(); }
                """);
    }

    @Test
    void namesSiblingsPassTheirSuperclassUsedInAHelper() throws Exception {
        assertAssets(List.of("SHA-256 in <init>"), """
                static abstract class Named {
                    protected final int alg;
                    Named(int alg) { this.alg = alg; }
                    abstract void use() throws Exception;
                }
                static String name(int alg) { return alg == 1 ? "SHA-256" : "MD5"; }
                static void make(int alg) throws Exception { MessageDigest.getInstance(name(alg)); }
                static class Digest extends Named {
                    Digest() { super(1); }
                    void use() throws Exception { make(alg); }
                }
                static class Label extends Named {
                    Label() { super(2); }
                    void use() { System.out.println(alg); }
                }
                static void digest() throws Exception { new Digest().use(); new Label().use(); }
                """);
    }

    /** What {@code this} was made with, handed to another object: of the objects this can be, not of its siblings. */
    @Test
    void namesSiblingsPassTheirSuperclassHandedToAnotherObject() throws Exception {
        assertAssets(List.of("SHA-256 in <init>"), """
                static abstract class Named {
                    private final String alg;
                    Named(String alg) { this.alg = alg; }
                    final String alg() { return alg; }
                }
                static final class Hasher {
                    private final String name;
                    Hasher(String name) { this.name = name; }
                    void hash() throws Exception { MessageDigest.getInstance(name); }
                }
                static final class Digest extends Named {
                    private final Hasher hasher;
                    Digest() { super("SHA-256"); hasher = new Hasher(alg()); }
                    void use() throws Exception { hasher.hash(); }
                }
                static final class Label extends Named {
                    Label() { super("MD5"); }
                    void print() { System.out.println(alg()); }
                }
                static void digest() throws Exception { new Digest().use(); new Label().print(); }
                """);
    }

    /** A setter called on this by a subclass: chosen for the subclass's objects only. */
    @Test
    void namesSiblingsSetInTheirSuperclass() throws Exception {
        assertAssets(List.of("SHA-256 in <init>"), """
                static abstract class Named {
                    private String alg;
                    final void set(String alg) { this.alg = alg; }
                    final String alg() { return alg; }
                }
                static void make(String alg) throws Exception { MessageDigest.getInstance(alg); }
                static final class Digest extends Named {
                    Digest() { set("SHA-256"); }
                    void use() throws Exception { make(alg()); }
                }
                static final class Label extends Named {
                    Label() { set("MD5"); }
                    void print() { System.out.println(alg()); }
                }
                static void digest() throws Exception { new Digest().use(); new Label().print(); }
                """);
    }

    /** Getters nothing overrides, as jose4j's {@code getJavaAlgorithm()}: called on this, they run whatever it is. */
    @Test
    void namesFromAGetterOfThisNothingOverrides() throws Exception {
        assertAssets(List.of("MD5 in <init>", "SHA-256 in <init>"), """
                static abstract class Algorithm {
                    private String alg;
                    void setAlg(String alg) { this.alg = alg; }
                    String getAlg() { return alg; }
                    void digest() throws Exception { MessageDigest.getInstance(getAlg()); }
                }
                static class Sha extends Algorithm { Sha() { setAlg("SHA-256"); } }
                static class Md extends Algorithm { Md() { setAlg("MD5"); } }
                static void digest(Algorithm a) throws Exception { a.digest(); }
                static void make() throws Exception { digest(new Sha()); digest(new Md()); }
                """);
    }

    /** A subclass's object isn't what this is where it overrides the method, unless it calls the superclass's. */
    @Test
    @Disabled("P35 in docs/roadmap.md: this is taken for any subclass's object")
    void namesOfSubclassesOverridingTheMethodOfThis() throws Exception {
        assertAssets(List.of("SHA-256 in <init>"), """
                static abstract class Algorithm {
                    private final String alg;
                    Algorithm(String alg) { this.alg = alg; }
                    final String getAlg() { return alg; }
                    void digest() throws Exception { MessageDigest.getInstance(getAlg()); }
                }
                static class Sha extends Algorithm { Sha() { super("SHA-256"); } }
                static class Label extends Algorithm {
                    Label() { super("MD5"); }
                    void digest() { System.out.println(getAlg()); }
                }
                static void digest(Algorithm a) throws Exception { a.digest(); }
                static void make() throws Exception { digest(new Sha()); digest(new Label()); }
                """);
    }

    /** The object says which runs. */
    @Test
    void nameFromAGetterOfThisThatIsOverridden() throws Exception {
        assertAssets(List.of("MD5 in digest", "SHA-256 in digest"), """
                static class Algorithm {
                    private String alg = "MD5";
                    String getAlg() { return alg; }
                    void digest() throws Exception { MessageDigest.getInstance(getAlg()); }
                }
                static class Sha extends Algorithm {
                    private String own = "SHA-256";
                    String getAlg() { return own; }
                }
                static void make() throws Exception { new Sha().digest(); new Algorithm().digest(); }
                """);
    }

    /** As jose4j's {@code CipherUtil.getCipher}: which of its callers gives the cipher the vector isn't known. */
    @Test
    void vectorGivenToACipherMadeInAHelper() throws Exception {
        assertAssets(List.of("AES-CBC-PKCS5 in <init>", "AES-GCM in <init>",
                "initialization-vector@unknown in encrypt"), """
                        static abstract class Algorithm {
                            private final String alg;
                            Algorithm(String alg) { this.alg = alg; }
                            String getAlg() { return alg; }
                        }
                        static Cipher cipher(String alg) throws Exception { return Cipher.getInstance(alg); }
                        static class Cbc extends Algorithm {
                            Cbc() { super("AES/CBC/PKCS5Padding"); }
                            void encrypt(Key k, byte[] iv) throws Exception {
                                cipher(getAlg()).init(1, k, new javax.crypto.spec.IvParameterSpec(iv));
                            }
                        }
                        static class Gcm extends Algorithm {
                            Gcm() { super("AES/GCM/NoPadding"); }
                            Cipher make() throws Exception { return cipher(getAlg()); }
                        }
                        """);
    }

    /** Which object a registry hands out isn't known, but the method called on it is of one class. */
    @Test
    void nameOfAnObjectFromARegistry() throws Exception {
        assertAssets(List.of("SHA-256 in <init>"), """
                static abstract class Named {
                    private final String alg;
                    Named(String alg) { this.alg = alg; }
                    final String alg() { return alg; }
                    abstract void use() throws Exception;
                }
                static final class Digest extends Named {
                    Digest() { super("SHA-256"); }
                    void use() throws Exception { MessageDigest.getInstance(alg()); }
                }
                static final class Label extends Named {
                    Label() { super("MD5"); }
                    void use() { System.out.println(alg()); }
                }
                static void digest(java.util.Iterator<Named> registered) throws Exception { registered.next().use(); }
                static void register(java.util.Collection<Named> all) { all.add(new Digest()); all.add(new Label()); }
                """);
    }

    @Test
    @Disabled("P34 in docs/roadmap.md: an object made in a helper is one object for all its callers")
    void nameOfAnObjectMadeInAHelper() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), """
                static final class Conf {
                    private String alg;
                    void set(String alg) { this.alg = alg; }
                    String alg() { return alg; }
                }
                static Conf create() { return new Conf(); }
                static void digest() throws Exception {
                    Conf c = create();
                    c.set("SHA-256");
                    MessageDigest.getInstance(c.alg());
                }
                static void label() { Conf c = create(); c.set("MD5"); System.out.println(c.alg()); }
                """);
    }

    @Test
    void nameStoredIntoAFieldOfALibrary() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), """
                static class Strong extends Names.Base { Strong() { alg = "SHA-256"; } }
                static void digest() throws Exception { MessageDigest.getInstance(new Strong().alg()); }
                """);
    }

    @Test
    void nameEachObjectSetsItself() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), """
                static class Conf {
                    private String alg;
                    void strong() { alg = "SHA-256"; }
                    void weak() { alg = "MD5"; }
                    String alg() { return alg; }
                }
                static void digest() throws Exception {
                    Conf c = new Conf();
                    c.strong();
                    MessageDigest.getInstance(c.alg());
                }
                static void label() { Conf c = new Conf(); c.weak(); System.out.println(c.alg()); }
                """);
    }

    private static final String CONF = """
            static class Conf {
                String alg;
                Conf() { }
                Conf(String alg) { this.alg = alg; }
                void strong() { alg = "SHA-256"; }
                void weak() { alg = "MD5"; }
            }
            """;

    /** Read from the object itself, not through a getter: what's stored into another isn't its. */
    @Test
    void fieldOfEachObject() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), CONF + """
                static void digest() throws Exception {
                    Conf c = new Conf();
                    c.strong();
                    MessageDigest.getInstance(c.alg);
                }
                static void label() { Conf c = new Conf(); c.weak(); System.out.println(c.alg); }
                """);
        assertAssets(List.of("SHA-256 in digest"), """
                static class Conf { String alg; }
                static void digest() throws Exception {
                    Conf c = new Conf();
                    c.alg = "SHA-256";
                    MessageDigest.getInstance(c.alg);
                }
                static void label() { Conf c = new Conf(); c.alg = System.getProperty("label"); }
                """);
    }

    @Test
    void fieldSetByAHelper() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), CONF + """
                static void digest() throws Exception {
                    Conf c = new Conf();
                    configure(c);
                    MessageDigest.getInstance(c.alg);
                }
                static void configure(Conf c) { c.strong(); }
                static void label() { Conf c = new Conf(); c.weak(); }
                """);
    }

    /** A constant stored into an object that isn't known may be this one's. */
    @Test
    void fieldSetOnAnObjectNotKnown() throws Exception {
        assertAssets(List.of("MD5 in digest", "SHA-256 in digest"), CONF + """
                static void digest(List<Conf> l) throws Exception {
                    Conf c = new Conf();
                    c.strong();
                    l.add(c);
                    l.get(0).weak();
                    MessageDigest.getInstance(c.alg);
                }
                """);
        assertAssets(List.of("MD5 in digest", "SHA-256 in digest"), CONF + """
                static void digest() throws Exception {
                    Conf c = new Conf();
                    c.strong();
                    Runnable r = c::weak;
                    r.run();
                    MessageDigest.getInstance(c.alg);
                }
                """);
    }

    /** What never runs stores nothing (D27); what runs without a call in the program, e.g. an entry point, may. */
    @Test
    void fieldSetByWhatNeverRuns() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), CONF + """
                static final Conf SHARED = new Conf();
                static void digest() throws Exception {
                    SHARED.strong();
                    MessageDigest.getInstance(SHARED.alg);
                }
                static void unused() { SHARED.weak(); }
                static void unused(Conf c) { c.weak(); }
                """);
        assertAssets(List.of("MD5 in digest", "SHA-256 in digest"), CONF + """
                static void digest() throws Exception {
                    Conf c = new Conf();
                    c.strong();
                    MessageDigest.getInstance(c.alg);
                }
                static void init(Conf c) { c.weak(); }
                """);
    }

    /** What never runs chooses a name in a method of the object: said there, as one passed to a constructor is. */
    @Disabled("P45 in docs/roadmap.md: a name stored by a call that never runs isn't reported anywhere")
    @Test
    void nameSetByWhatNeverRuns() throws Exception {
        assertAssets(List.of("MD5 in unused", "SHA-256 in digest"), CONF + """
                static void digests() throws Exception {
                    Conf c = new Conf();
                    c.strong();
                    digest(c);
                }
                static void unused() throws Exception {
                    Conf c = new Conf();
                    c.weak();
                    digest(c);
                }
                static void digest(Conf c) throws Exception { MessageDigest.getInstance(c.alg); }
                """);
    }

    /** A table made in one call, as one made with put is. */
    @Disabled("P46 in docs/roadmap.md: what Map.of and the like are given isn't known to be in the map")
    @Test
    void tableOfAnImmutableMap() throws Exception {
        assertAssets(List.of("SHA-256 in <clinit>"), """
                static final Map<String, Md> TABLE = Map.of("a", new Md("SHA-256"), "b", new Md("MD5"));
                static void digest() throws Exception { MessageDigest.getInstance(TABLE.get("a").alg); }
                static final class Md {
                    final String alg;
                    Md(String alg) { this.alg = alg; }
                }
                """);
    }

    /** The map may be the one passed, which nothing is known about: said so, not only what the other holds. */
    @Test
    void oneOfTheMapsNotKnown() throws Exception {
        assertAssets(List.of("SHA-256 in digest", "unknown in digest, open"), """
                public static void digest(Map<String, Md> given) throws Exception {
                    Map<String, Md> m = new HashMap<>();
                    m.put("a", new Md("SHA-256"));
                    if (given != null) {
                        m = given;
                    }
                    MessageDigest.getInstance(m.get("a").alg);
                }
                static final class Md {
                    final String alg;
                    Md(String alg) { this.alg = alg; }
                }
                """);
    }

    /** The object may be the one from the list, which nothing is known about: said so. */
    @Test
    void oneOfTheObjectsNotKnown() throws Exception {
        assertAssets(List.of("SHA-256 in digest", "unknown in digest, open"), """
                static void digest(boolean b, List<Md> list) throws Exception {
                    Md m = new Md("SHA-256");
                    if (b) {
                        m = list.get(0);
                    }
                    MessageDigest.getInstance(m.alg);
                }
                static final class Md {
                    final String alg;
                    Md(String alg) { this.alg = alg; }
                }
                """);
    }

    /** A name chosen at run time beside one a caller passes: unknown where it's chosen, and null isn't one. */
    @Test
    void nameReadAtRunTimeOrPassed() throws Exception {
        assertAssets(List.of("SHA-256 in user", "SHA-512 in user", "unknown in digest, open"), """
                static void digest(String name, boolean b) throws Exception {
                    String n = name;
                    if (b) {
                        n = System.getProperty("digest");
                    }
                    MessageDigest.getInstance(n);
                }
                static void digestOrNot(String name, boolean b) throws Exception {
                    MessageDigest.getInstance(b ? null : name);
                }
                static void user() throws Exception {
                    digest("SHA-256", true);
                    digestOrNot("SHA-512", true);
                }
                """);
    }

    /** An object's name read at run time is said to be unknown where the object is given it. */
    @Test
    void nameOfAnObjectReadAtRunTime() throws Exception {
        assertAssets(List.of("SHA-256 in <clinit>", "unknown in <clinit>, open"), """
                static final Md CONFIGURED = new Md(System.getProperty("digest"));
                static final Md FIXED = new Md("SHA-256");
                static void digest(boolean b) throws Exception {
                    MessageDigest.getInstance((b ? CONFIGURED : FIXED).alg);
                }
                static final class Md {
                    final String alg;
                    Md(String alg) { this.alg = alg; }
                }
                """);
    }

    /** The same for an object a method of its own makes, of what it's passed. */
    @Test
    void nameOfAnObjectMadeOfOneReadAtRunTime() throws Exception {
        assertAssets(List.of("SHA-256 in <clinit>", "unknown in <clinit>, open"), """
                static final Md CONFIGURED = Md.of(System.getProperty("digest"));
                static final Md FIXED = Md.of("SHA-256");
                static void digest(boolean b) throws Exception {
                    MessageDigest.getInstance((b ? CONFIGURED : FIXED).alg);
                }
                static final class Md {
                    final String alg;
                    private Md(String alg) { this.alg = alg; }
                    static Md of(String alg) { return new Md(alg); }
                }
                """);
    }

    /** And where the object is passed to the method using it. */
    @Test
    void nameOfAnObjectPassedReadAtRunTime() throws Exception {
        assertAssets(List.of("SHA-256 in fixed", "unknown in configured, open"), """
                static void configured() throws Exception { digest(new Md(System.getProperty("digest"))); }
                static void fixed() throws Exception { digest(new Md("SHA-256")); }
                static void digest(Md md) throws Exception { MessageDigest.getInstance(md.alg); }
                static final class Md {
                    final String alg;
                    Md(String alg) { this.alg = alg; }
                }
                """);
    }

    /** And where only the JDK calls the method using it. */
    @Test
    void nameOfAnObjectTheJdkCallsReadAtRunTime() throws Exception {
        assertAssets(List.of("SHA-256 in start", "unknown in start, open"), """
                static void start() {
                    new Thread(new Job(System.getProperty("digest"))).start();
                    new Thread(new Job("SHA-256")).start();
                }
                static final class Job implements Runnable {
                    final String alg;
                    Job(String alg) { this.alg = alg; }
                    public void run() {
                        try { MessageDigest.getInstance(alg); } catch (Exception e) { throw new RuntimeException(e); }
                    }
                }
                """);
    }

    /** An object without a name isn't one of a name that isn't known. */
    @Test
    void nullForAnObjectsName() throws Exception {
        assertAssets(List.of("SHA-256 in <clinit>"), """
                static final Md NONE = Md.of(null);
                static final Md FIXED = Md.of("SHA-256");
                static void digest(boolean b) throws Exception {
                    final Md md = b ? NONE : FIXED;
                    if (md.alg != null) MessageDigest.getInstance(md.alg);
                }
                static final class Md {
                    final String alg;
                    private Md(String alg) { this.alg = alg; }
                    static Md of(String alg) { return new Md(alg); }
                }
                """);
    }

    /** One of the objects in a table: an alternative of the lookup, not a use of its own. */
    @Test
    void nameOfARowReadAtRunTime() throws Exception {
        assertAssets(List.of("SHA-256 in <clinit>", "unknown in digest, open"), """
                static final java.util.Map<String, Md> TABLE = new java.util.HashMap<>();
                static {
                    TABLE.put("a", new Md("SHA-256"));
                    TABLE.put("b", new Md(System.getProperty("digest")));
                }
                static void digest(String key) throws Exception { MessageDigest.getInstance(TABLE.get(key).alg); }
                static final class Md {
                    final String alg;
                    Md(String alg) { this.alg = alg; }
                }
                """);
    }

    /** What a getter gives is as open as what it's called on, also where a method chose that. */
    @Test
    void getterOfOneOfTheObjectsNotKnown() throws Exception {
        assertAssets(List.of("SHA-256 in pick", "unknown in digest, open"), """
                static void digest(boolean b, List<Md> list) throws Exception {
                    MessageDigest.getInstance(pick(b, list).alg());
                }
                static Md pick(boolean b, List<Md> list) {
                    return b ? list.get(0) : new Md("SHA-256");
                }
                static final class Md {
                    private final String alg;
                    Md(String alg) { this.alg = alg; }
                    String alg() { return alg; }
                }
                """);
    }

    /** None of the JDK's empty maps is one more the lookup may be in, nor is null. */
    @Test
    void oneOfTheMapsEmpty() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), """
                static void digest(int i) throws Exception {
                    Map<String, Md> m = null;
                    switch (i) {
                        case 0: m = Map.of(); break;
                        case 1: m = java.util.Collections.emptyMap(); break;
                        case 2: m = java.util.Collections.EMPTY_MAP; break;
                        case 3: break;
                        default: m = new HashMap<>(); m.put("a", new Md("SHA-256"));
                    }
                    MessageDigest.getInstance(m.get("a").alg);
                }
                static final class Md {
                    final String alg;
                    Md(String alg) { this.alg = alg; }
                }
                """);
    }

    /** An empty map a field starts with holds nothing, and hides nothing. */
    @Test
    void fieldStartingWithAnEmptyMap() throws Exception {
        assertAssets(List.of("SHA-256 in fill"), """
                static Map<String, Md> table = Map.of();
                static void fill() {
                    Map<String, Md> m = new HashMap<>();
                    m.put("a", new Md("SHA-256"));
                    table = m;
                }
                static void digest() throws Exception { fill(); MessageDigest.getInstance(table.get("a").alg); }
                static final class Md {
                    final String alg;
                    Md(String alg) { this.alg = alg; }
                }
                """);
    }

    /** A name set on an object a factory returns is only that one's, as the mode of an XMLCipher is. */
    @Test
    void nameSetOnAnObjectReturned() throws Exception {
        assertAssets(List.of("SHA-256 in digests"), """
                static class Conf {
                    private String alg;
                    void set(String alg) { this.alg = alg; }
                    void digest() throws Exception { MessageDigest.getInstance(alg); }
                    void print() { System.out.println(alg); }
                }
                static Conf create() { return new Conf(); }
                static Conf other() { return new Conf(); }
                static void digests() throws Exception {
                    Conf a = create();
                    a.set("SHA-256");
                    a.digest();
                    Conf b = other();
                    b.set("MD5");
                    b.print();
                }
                """);
    }

    /** A name set through an interface is found on the object, as whether a cipher encrypts is. */
    @Test
    void nameSetThroughAnInterface() throws Exception {
        assertAssets(List.of("SHA-256 in digests"), """
                interface Settable { void set(String alg); }
                static class Conf implements Settable {
                    private String alg;
                    public void set(String alg) { this.alg = alg; }
                    void digest() throws Exception { MessageDigest.getInstance(alg); }
                }
                static void digests() throws Exception {
                    Conf a = new Conf();
                    Settable s = a;
                    s.set("SHA-256");
                    a.digest();
                    Settable b = new Conf();
                    b.set("MD5");
                }
                """);
    }

    /** The name passed to the constructor is chosen at the call, which says itself that it never runs. */
    @Test
    void namePassedByWhatNeverRuns() throws Exception {
        assertAssets(List.of("MD5 in unused", "SHA-256 in digests"), """
                static class Conf { final String alg; Conf(String alg) { this.alg = alg; } }
                static void digests() throws Exception { digest(new Conf("SHA-256")); }
                static void unused() throws Exception { digest(new Conf("MD5")); }
                static void digest(Conf c) throws Exception { MessageDigest.getInstance(c.alg); }
                """);
    }

    /** A copy holds what's copied: through a getter that could be overridden, nothing is left out. */
    @ParameterizedTest
    @ValueSource(strings = { "c.alg", "c.alg()" })
    void fieldOfACopy(String copied) throws Exception {
        assertAssets(copied.equals("c.alg") ? List.of("MD5 in digest", "SHA-256 in digest")
                : List.of("MD5 in digest, open", "SHA-256 in digest, open"), """
                        public static class Conf {
                            private String alg;
                            Conf() { }
                            private Conf(Conf c) { alg = %s; }
                            void strong() { alg = "SHA-256"; }
                            void weak() { alg = "MD5"; }
                            public String alg() { return alg; }
                            void digest() throws Exception { MessageDigest.getInstance(new Conf(this).alg); }
                        }
                        static void digests() throws Exception {
                            Conf a = new Conf();
                            a.strong();
                            a.digest();
                            Conf b = new Conf();
                            b.weak();
                            b.digest();
                        }
                        """.formatted(copied));
    }

    private static final String GETTERS = """
            static class Conf {
                private String alg;
                void strong() { alg = "SHA-256"; }
                void weak() { alg = "MD5"; }
                private String raw() { return alg; }
                final String alg() { return raw(); }
                final String orDefault() { return alg == null ? "SHA-512" : alg; }
            }
            static void label() { Conf c = new Conf(); c.weak(); System.out.println(c.alg() + c.orDefault()); }
            """;

    /** A getter's getter reads the same object; what isn't the field's stays beside what the object holds. */
    @Test
    void getterOfEachObject() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), GETTERS + """
                static void digest() throws Exception {
                    Conf c = new Conf();
                    c.strong();
                    MessageDigest.getInstance(c.alg());
                }
                """);
        assertAssets(List.of("SHA-256 in digest", "SHA-512 in digest"), GETTERS + """
                static void digest() throws Exception {
                    Conf c = new Conf();
                    c.strong();
                    MessageDigest.getInstance(c.orDefault());
                }
                """);
    }

    @Test
    void fieldOfThisAtTheCall() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), """
                static class Conf {
                    private String alg;
                    void strong() { alg = "SHA-256"; }
                    void weak() { alg = "MD5"; }
                    void digest() throws Exception { MessageDigest.getInstance(alg); }
                    void print() { System.out.println(alg); }
                }
                static void use() throws Exception { Conf c = new Conf(); c.strong(); c.digest(); }
                static void label() { Conf c = new Conf(); c.weak(); c.print(); }
                """);
    }

    @Test
    void getterOfAnObjectPassed() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), GETTERS + """
                static void digest(Conf c) throws Exception { MessageDigest.getInstance(c.alg()); }
                static void use() throws Exception { Conf c = new Conf(); c.strong(); digest(c); }
                """);
    }

    /** One of several objects, or one that isn't known: nothing any of them may hold is left out. */
    @Test
    void getterOfOneOfTheObjects() throws Exception {
        assertAssets(List.of("MD5 in digest", "SHA-256 in digest"), GETTERS + """
                static void digest(boolean b) throws Exception {
                    Conf strong = new Conf();
                    strong.strong();
                    Conf weak = new Conf();
                    weak.weak();
                    MessageDigest.getInstance((b ? strong : weak).alg());
                }
                """);
        assertAssets(List.of("MD5 in digest", "SHA-256 in digest"), GETTERS + """
                static void digest(List<Conf> l) throws Exception {
                    Conf c = new Conf();
                    c.strong();
                    l.add(c);
                    MessageDigest.getInstance(l.get(0).alg());
                }
                """);
    }

    /** The object read may also be one nothing is known of: any other's name may be its. */
    @Test
    void fieldOfAnObjectPartlyUnknown() throws Exception {
        for (String other : List.of("s.get()", "a[0]", "l.get(0)", "kept")) {
            for (String read : List.of("c.alg", "c.alg()")) {
                assertAssets(List.of("MD5 in digest", "SHA-256 in digest"), GETTERS + """
                        static Conf kept;
                        static void keep(Supplier<Conf> s) { kept = s.get(); }
                        static void digest(boolean b, Supplier<Conf> s, Conf[] a, List<Conf> l) throws Exception {
                            Conf c = new Conf();
                            c.strong();
                            if (b) { c = %s; }
                            MessageDigest.getInstance(%s);
                        }
                        """.formatted(other, read));
            }
        }
    }

    /** Passed on, by several callers, or by one that doesn't know it. */
    @Test
    void objectsPassed() throws Exception {
        final String digest = GETTERS + """
                static void digest(Conf c) throws Exception { MessageDigest.getInstance(c.alg()); }
                static void on(Conf c) throws Exception { digest(c); }
                static Conf strongOne() { Conf c = new Conf(); c.strong(); return c; }
                static Conf weakOne() { Conf c = new Conf(); c.weak(); return c; }
                """;
        assertAssets(List.of("SHA-256 in digest"), digest + """
                static void use() throws Exception { on(strongOne()); }
                """);
        assertAssets(List.of("MD5 in digest", "SHA-256 in digest"), digest + """
                static void use() throws Exception { on(strongOne()); digest(weakOne()); }
                """);
        assertAssets(List.of("MD5 in digest", "SHA-256 in digest"), digest + """
                static void use(Supplier<Conf> s) throws Exception { on(strongOne()); on(s.get()); }
                """);
    }

    /**
     * One caller gives an object it knows, another one it doesn't, which may be any: no object's name
     * is left out. What alg() gives on that one counts as unknown,
     * though only one runs: a method that may be overridden isn't followed on an object of any class.
     */
    @Test
    void objectsPassedBesideAnyOther() throws Exception {
        assertAssets(List.of("MD5 in weakOne", "SHA-256 in use", "unknown in digest, open"), """
                static class Conf {
                    private final String alg;
                    Conf(String alg) { this.alg = alg; }
                    String alg() { return alg; }
                }
                static void digest(Conf c) throws Exception { MessageDigest.getInstance(c.alg()); }
                static void use(Supplier<Conf> s) throws Exception { digest(new Conf("SHA-256")); digest(s.get()); }
                static Supplier<Conf> weakOne() { Conf c = new Conf("MD5"); return () -> c; }
                """);
    }

    /** Its field, read directly, through a method of its own and through one of another object. */
    @Test
    void fieldOfAnObjectPassed() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), GETTERS + """
                static void digest(Conf c) throws Exception { MessageDigest.getInstance(c.alg); }
                static void use() throws Exception { Conf c = new Conf(); c.strong(); digest(c); }
                """);
        assertAssets(List.of("SHA-256 in digest"), GETTERS + """
                static String nameOf(Conf c) { return c.alg(); }
                static void digest(Conf c) throws Exception { MessageDigest.getInstance(nameOf(c)); }
                static void use() throws Exception { Conf c = new Conf(); c.strong(); digest(c); }
                """);
    }

    /** Given by its constructor's caller. */
    @Test
    void constructedObjectPassed() throws Exception {
        assertAssets(List.of("SHA-256 in use"), """
                static class Conf {
                    String alg;
                    Conf(String alg) { this.alg = alg; }
                }
                static void digest(Conf c) throws Exception { MessageDigest.getInstance(c.alg); }
                static void use() throws Exception { digest(new Conf("SHA-256")); }
                static void label() { System.out.println(new Conf("MD5").alg); }
                """);
        assertAssets(List.of("SHA-256 in use"), """
                static class Conf {
                    private final String alg;
                    Conf(String alg) { this.alg = alg; }
                    String alg() { return alg; }
                }
                static void digest(Conf c) throws Exception { MessageDigest.getInstance(c.alg()); }
                static void use() throws Exception { digest(new Conf("SHA-256")); }
                static void label() { System.out.println(new Conf("MD5").alg()); }
                """);
    }

    /** Never set, it's null: not what another object holds. */
    @Test
    void fieldNeverSet() throws Exception {
        assertAssets(List.of("unknown in digest, open"), CONF + """
                static void digest() throws Exception { MessageDigest.getInstance(new Conf().alg); }
                static void label() { new Conf().weak(); new Conf().strong(); }
                """);
    }

    /** Both setters called on one object: nothing it may hold is left out, though another object is set, too. */
    @Test
    void nameSetTwice() throws Exception {
        assertAssets(List.of("MD5 in digest", "SHA-256 in digest"), """
                static class Conf implements Cloneable {
                    String alg;
                    void strong() { alg = "SHA-256"; }
                    void weak() { alg = "MD5"; }
                    String alg() { return alg; }
                    public Conf clone() { try { return (Conf) super.clone(); } catch (Exception e) { return null; } }
                }
                static void other() { Conf o = new Conf(); o.weak(); use(o); }
                static void use(Object o) { }
                static void digest() throws Exception {
                    Conf c = new Conf();
                    c.strong(); c.weak();
                    MessageDigest.getInstance(c.alg());
                }
                """);
    }

    /** A helper given the object sets it: nothing it may hold is left out, though another object is set, too. */
    @Test
    void nameSetByAHelper() throws Exception {
        assertAssets(List.of("MD5 in digest", "SHA-256 in digest"), """
                static class Conf implements Cloneable {
                    String alg;
                    void strong() { alg = "SHA-256"; }
                    void weak() { alg = "MD5"; }
                    String alg() { return alg; }
                    public Conf clone() { try { return (Conf) super.clone(); } catch (Exception e) { return null; } }
                }
                static void other() { Conf o = new Conf(); o.weak(); use(o); }
                static void use(Object o) { }
                static void change(Conf c) { c.weak(); }
                static void digest() throws Exception {
                    Conf c = new Conf();
                    c.strong(); change(c);
                    MessageDigest.getInstance(c.alg());
                }
                """);
    }

    /** A setter run through a method reference: nothing it may hold is left out, though another object is set, too. */
    @Test
    void nameSetThroughAMethodReference() throws Exception {
        assertAssets(List.of("MD5 in digest", "SHA-256 in digest"), """
                static class Conf implements Cloneable {
                    String alg;
                    void strong() { alg = "SHA-256"; }
                    void weak() { alg = "MD5"; }
                    String alg() { return alg; }
                    public Conf clone() { try { return (Conf) super.clone(); } catch (Exception e) { return null; } }
                }
                static void other() { Conf o = new Conf(); o.weak(); use(o); }
                static void use(Object o) { }
                static void digest() throws Exception {
                    Conf c = new Conf();
                    c.strong(); Runnable r = c::weak; r.run();
                    MessageDigest.getInstance(c.alg());
                }
                """);
    }

    /**
     * A setter run through a method reference where another object is set, too: nothing it may hold is left out, though another
     * object is set, too.
     */
    @Test
    void nameSetThroughAMethodReferenceBesideACall() throws Exception {
        assertAssets(List.of("MD5 in digest", "SHA-256 in digest"), """
                static class Conf implements Cloneable {
                    String alg;
                    void strong() { alg = "SHA-256"; }
                    void weak() { alg = "MD5"; }
                    String alg() { return alg; }
                    public Conf clone() { try { return (Conf) super.clone(); } catch (Exception e) { return null; } }
                }
                static void other() { Conf o = new Conf(); o.weak(); use(o); }
                static void use(Object o) { }
                static void digest() throws Exception {
                    Conf c = new Conf();
                    c.strong(); new Conf().weak(); Runnable r = c::weak; r.run();
                    MessageDigest.getInstance(c.alg());
                }
                """);
    }

    /** A setter run in a lambda: nothing it may hold is left out, though another object is set, too. */
    @Test
    void nameSetInALambda() throws Exception {
        assertAssets(List.of("MD5 in digest", "SHA-256 in digest"), """
                static class Conf implements Cloneable {
                    String alg;
                    void strong() { alg = "SHA-256"; }
                    void weak() { alg = "MD5"; }
                    String alg() { return alg; }
                    public Conf clone() { try { return (Conf) super.clone(); } catch (Exception e) { return null; } }
                }
                static void other() { Conf o = new Conf(); o.weak(); use(o); }
                static void use(Object o) { }
                static void digest() throws Exception {
                    final Conf c = new Conf();
                    c.strong(); Runnable r = () -> c.weak(); r.run();
                    MessageDigest.getInstance(c.alg());
                }
                """);
    }

    /** A setter run in a lambda given the object: nothing it may hold is left out, though another object is set, too. */
    @Test
    void nameSetInALambdaGivenIt() throws Exception {
        assertAssets(List.of("MD5 in digest", "SHA-256 in digest"), """
                static class Conf implements Cloneable {
                    String alg;
                    void strong() { alg = "SHA-256"; }
                    void weak() { alg = "MD5"; }
                    String alg() { return alg; }
                    public Conf clone() { try { return (Conf) super.clone(); } catch (Exception e) { return null; } }
                }
                static void other() { Conf o = new Conf(); o.weak(); use(o); }
                static void use(Object o) { }
                static void digest() throws Exception {
                    Conf c = new Conf();
                    c.strong(); Consumer<Conf> r = o -> o.weak(); r.accept(c);
                    MessageDigest.getInstance(c.alg());
                }
                """);
    }

    /** An object taken from a list is set: nothing it may hold is left out, though another object is set, too. */
    @Test
    void nameSetThroughAListOfObjects() throws Exception {
        assertAssets(List.of("MD5 in digest", "SHA-256 in digest"), """
                static class Conf implements Cloneable {
                    String alg;
                    void strong() { alg = "SHA-256"; }
                    void weak() { alg = "MD5"; }
                    String alg() { return alg; }
                    public Conf clone() { try { return (Conf) super.clone(); } catch (Exception e) { return null; } }
                }
                static void other() { Conf o = new Conf(); o.weak(); use(o); }
                static void use(Object o) { }
                static void digest() throws Exception {
                    Conf c = new Conf();
                    c.strong(); List<Conf> l = new ArrayList<>(); l.add(c); l.get(0).weak();
                    MessageDigest.getInstance(c.alg());
                }
                """);
    }

    /** An object kept in a static field is set: nothing it may hold is left out, though another object is set, too. */
    @Test
    void nameSetThroughAField() throws Exception {
        assertAssets(List.of("MD5 in digest", "SHA-256 in digest"), """
                static class Conf implements Cloneable {
                    String alg;
                    void strong() { alg = "SHA-256"; }
                    void weak() { alg = "MD5"; }
                    String alg() { return alg; }
                    public Conf clone() { try { return (Conf) super.clone(); } catch (Exception e) { return null; } }
                }
                static void other() { Conf o = new Conf(); o.weak(); use(o); }
                static void use(Object o) { }
                static Conf held;
                static void change() { held.weak(); }
                static void digest() throws Exception {
                    Conf c = new Conf();
                    c.strong(); held = c; change();
                    MessageDigest.getInstance(c.alg());
                }
                """);
    }

    /** What a clone holds isn't known (P44 in docs/roadmap.md), which is said. */
    @Test
    void nameOfAClone() throws Exception {
        assertAssets(List.of("unknown in digest, open"), """
                static class Conf implements Cloneable {
                    String alg;
                    void strong() { alg = "SHA-256"; }
                    void weak() { alg = "MD5"; }
                    String alg() { return alg; }
                    public Conf clone() { try { return (Conf) super.clone(); } catch (Exception e) { return null; } }
                }
                static void other() { Conf o = new Conf(); o.weak(); use(o); }
                static void use(Object o) { }
                static void digest() throws Exception {
                    Conf c = new Conf();
                    c.strong(); c = c.clone();
                    MessageDigest.getInstance(c.alg());
                }
                """);
    }

    /**
     * A setter called on the object given, or a new one: which object it is isn't known, so neither is what it holds.
     */
    @Test
    void nameSetOnAGivenOrNewObject() throws Exception {
        assertAssets(List.of("MD5 in digest", "SHA-256 in digest"), """
                static class Conf {
                    String alg;
                    void strong() { alg = "SHA-256"; }
                    void weak() { alg = "MD5"; }
                    String alg() { return alg; }
                }
                static void other() { Conf o = new Conf(); o.weak(); use(o); }
                static void use(Object o) { }
                static void change(Conf c) { if (c == null) { c = new Conf(); } c.weak(); }
                static void digest() throws Exception {
                    Conf c = new Conf();
                    c.strong(); change(c);
                    MessageDigest.getInstance(c.alg());
                }
                """);
    }

    /**
     * A setter called on an object of a list, or a new one: which object it is isn't known, so neither is what it holds.
     */
    @Test
    void nameSetOnAListedOrNewObject() throws Exception {
        assertAssets(List.of("MD5 in digest", "SHA-256 in digest"), """
                static class Conf {
                    String alg;
                    void strong() { alg = "SHA-256"; }
                    void weak() { alg = "MD5"; }
                    String alg() { return alg; }
                }
                static void other() { Conf o = new Conf(); o.weak(); use(o); }
                static void use(Object o) { }
                static void digest() throws Exception {
                    Conf c = new Conf();
                    c.strong(); List<Conf> l = new ArrayList<>(); l.add(c); (l.isEmpty() ? new Conf() : l.get(0)).weak();
                    MessageDigest.getInstance(c.alg());
                }
                """);
    }

    /**
     * A getter called on the object given, or a new one: which object it is isn't known, so neither is what it holds.
     */
    @Test
    void nameReadOnAGivenOrNewObject() throws Exception {
        assertAssets(List.of("unknown in digest, open"), """
                static class Conf {
                    String alg;
                    void strong() { alg = "SHA-256"; }
                    void weak() { alg = "MD5"; }
                    String alg() { return alg; }
                }
                static void other() { Conf o = new Conf(); o.weak(); use(o); }
                static void use(Object o) { }
                static String of(Conf c) { if (c == null) { c = new Conf(); } return c.alg(); }
                static void digest() throws Exception {
                    Conf c = new Conf();
                    c.strong();
                    MessageDigest.getInstance(of(c));
                }
                """);
    }

    /**
     * A getter called on an object of a list, or a new one: which object it is isn't known, so neither is what it holds.
     */
    @Test
    void nameReadOnAListedOrNewObject() throws Exception {
        assertAssets(List.of("unknown in digest, open"), """
                static class Conf {
                    String alg;
                    void strong() { alg = "SHA-256"; }
                    void weak() { alg = "MD5"; }
                    String alg() { return alg; }
                }
                static void other() { Conf o = new Conf(); o.weak(); use(o); }
                static void use(Object o) { }
                static void digest() throws Exception {
                    Conf c = new Conf();
                    c.strong(); List<Conf> l = new ArrayList<>(); l.add(c); Conf d = l.isEmpty() ? new Conf() : l.get(0);
                    MessageDigest.getInstance(d.alg());
                }
                """);
    }

    /** Objects returned by the methods making them, each set by its caller. */
    @Test
    void nameEachObjectMadeElsewhereIsSet() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), """
                static class Conf {
                    String alg;
                    void strong() { alg = "SHA-256"; }
                    void weak() { alg = "MD5"; }
                    String alg() { return alg; }
                }
                static Conf one() { return new Conf(); }
                static Conf another() { return new Conf(); }
                static void digest() throws Exception {
                    Conf c = one();
                    c.strong();
                    MessageDigest.getInstance(c.alg());
                }
                static void other() { Conf o = another(); o.weak(); o.toString(); }
                """);
    }

    /** Names set by constructors and written into objects directly, each object with its own. */
    @Test
    void nameEachConstructorSets() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), """
                static class Conf {
                    String alg;
                    Conf() { alg = "SHA-256"; }
                    Conf(int size) { alg = "MD5"; }
                    String alg() { return alg; }
                }
                static void digest() throws Exception { MessageDigest.getInstance(new Conf().alg()); }
                static void other() { new Conf(1).alg(); }
                static void another() { Conf c = new Conf(1); c.alg = "SHA-1"; c.toString(); }
                """);
    }

    @Test
    @Disabled("P31 in docs/roadmap.md: what a field held before stays")
    void nameOverwritten() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), """
                static class Conf { String alg; }
                static void digest() throws Exception {
                    Conf c = new Conf();
                    c.alg = "MD5";
                    c.alg = "SHA-256";
                    MessageDigest.getInstance(c.alg);
                }
                """);
    }

    @Test
    @Disabled("P17 in docs/roadmap.md: a map keeps objects only")
    void nameFromAMapOfStrings() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), """
                static void digest() throws Exception {
                    Map<String, String> names = new HashMap<>();
                    names.put("alg", "SHA-256");
                    MessageDigest.getInstance(names.get("alg"));
                }
                """);
    }

    @Test
    void builderOfALibrary() throws Exception {
        assertAssets(List.of("SHA-512 in made"), """
                static class Strong extends Names.Fluent { public String alg() { return "SHA-512"; } }
                static class Weak extends Names.Fluent { public String alg() { return "MD5"; } }
                static void made() throws Exception { MessageDigest.getInstance(new Strong().fluent().alg()); }
                """);
    }

    @Test
    void generatorInitializedAgain() throws Exception {
        // neither cipher is said to use both sizes
        assertAssets(List.of("AES-128 in keys", "AES-256 in keys", "AES-CBC-PKCS5 in keys", "AES-CTR in keys",
                "secret-key@AES-128 in keys", "secret-key@AES-256 in keys"), """
                        static void keys() throws Exception {
                            KeyGenerator kg = KeyGenerator.getInstance("AES");
                            kg.init(128);
                            Cipher.getInstance("AES/CBC/PKCS5Padding").init(Cipher.ENCRYPT_MODE, kg.generateKey());
                            kg.init(256);
                            Cipher.getInstance("AES/CTR/NoPadding").init(Cipher.ENCRYPT_MODE, kg.generateKey());
                        }
                        """);
    }

    @Test
    void namePutTogether() throws Exception {
        assertAssets(List.of("RSA-PKCS1-1.5-SHA-256 in sign", "SHA-256 in sign"), """
                static class Conf { private String alg = "RSA"; final String alg() { return alg; } }
                static void sign() throws Exception { Signature.getInstance("SHA256with" + new Conf().alg()); }
                """);
    }

    @Test
    void nameTrimmedOrInAnotherCase() throws Exception {
        assertAssets(List.of("MD5 in trimmed", "SHA-1 in upper"), """
                static void trimmed() throws Exception { MessageDigest.getInstance(" MD5 ".trim()); }
                static void upper() throws Exception { MessageDigest.getInstance("sha-1".toUpperCase()); }
                """);
    }

    @Test
    void methodReference() throws Exception {
        assertAssets(List.of("unknown in digest, open"), """
                interface Maker { MessageDigest make(String name) throws Exception; }
                static MessageDigest with(Maker maker, String name) throws Exception { return maker.make(name); }
                static void digest() throws Exception { with(MessageDigest::getInstance, "SHA-512/256"); }
                """);
    }

    @Test
    void fieldOfTheObjectAMethodIsCalledOn() throws Exception {
        assertAssets(List.of("SHA3-256 in digest"), """
                static class Hasher {
                    private final String alg;
                    Hasher(String alg) { this.alg = alg; }
                    String alg() { return alg; }
                    byte[] hash(byte[] b) throws Exception { return MessageDigest.getInstance(alg).digest(b); }
                }
                static String label() { return new Hasher("not-an-algorithm").alg(); }
                static void digest(byte[] b) throws Exception { new Hasher("SHA3-256").hash(b); }
                """);
    }

    @Test
    void arrayAHelperMayWrite() throws Exception {
        assertAssets(List.of("MD5 in kept", "SHA3-384 in passed, open"), """
                static void change(String[] names) { names[0] = System.getProperty("alg"); }
                static void passed() throws Exception {
                    String[] names = { "SHA3-384" };
                    change(names);
                    MessageDigest.getInstance(names[0]);
                }
                static void kept() throws Exception {
                    String[] names = { "MD5" };
                    MessageDigest.getInstance(names[0]);
                }
                """);
    }

    @Test
    void nameFromALibrary() throws Exception {
        assertAssets(List.of("SHA-384 in ofField", "SHA3-512 in strong"), """
                static void ofField() throws Exception { MessageDigest.getInstance(Names.hash); }
                static void ofObject() throws Exception { MessageDigest.getInstance(Names.strong().alg()); }
                """);
    }

    @Test
    void nameChosenByWhatACallerPasses() throws Exception {
        assertAssets(List.of("SHA-512 in digest"), """
                static MessageDigest of(int bits) throws Exception {
                    return MessageDigest.getInstance(bits == 256 ? "SHA-256" : "SHA-512");
                }
                static void digest() throws Exception { of(512); }
                """);
    }

    @Test
    void namePutTogetherFromWhatACallerPasses() throws Exception {
        assertAssets(List.of("AES-CTR in encrypt", "SHA-512 in digest"), """
                static MessageDigest of(int bits) throws Exception { return MessageDigest.getInstance("SHA-" + bits); }
                static void digest() throws Exception { of(512); }
                static Cipher cipher(String mode, String padding) throws Exception {
                    return Cipher.getInstance("AES/" + mode + "/" + padding);
                }
                static void encrypt() throws Exception { cipher("CTR", "NoPadding"); }
                """);
    }

    @Test
    void nameACallerPassesInAnotherCase() throws Exception {
        assertAssets(List.of("SHA-1 in digest"), """
                static MessageDigest of(String name) throws Exception { return MessageDigest.getInstance(name.toUpperCase()); }
                static void digest() throws Exception { of("sha-1"); }
                """);
    }

    /** The name is put together on the way, then passed on to the method making the call. */
    @Test
    void namePutTogetherAndPassedOn() throws Exception {
        assertAssets(List.of("SHA-384 in small", "SHA-512 in digest"), """
                static MessageDigest named(String name) throws Exception { return MessageDigest.getInstance(name); }
                static String name(int bits) { return "SHA-" + bits; }
                static MessageDigest of(int bits) throws Exception { return named("SHA-" + bits); }
                static MessageDigest through(int bits) throws Exception { return MessageDigest.getInstance(name(bits)); }
                static void digest() throws Exception { of(512); }
                static void small() throws Exception { through(384); }
                """);
    }

    /** One caller's name can't be told: what the others give is known all the same, and that it isn't all. */
    @Test
    void namePutTogetherFromWhatOnlySomeCallersKnow() throws Exception {
        assertAssets(List.of("SHA-512 in digest", "unknown in of, open"), """
                static MessageDigest of(String bits) throws Exception { return MessageDigest.getInstance("SHA-" + bits); }
                static void digest() throws Exception { of("512"); }
                static void configured() throws Exception { of(System.getProperty("bits")); }
                """);
    }

    /** Where a name is put together, one part isn't known: a caller giving another part doesn't hide that (D31). */
    @Test
    void partNotKnownOnTheWayDown() throws Exception {
        assertAssets(List.of("unknown in of, open"), """
                static MessageDigest of(String family, String bits) throws Exception {
                    return MessageDigest.getInstance(family + bits);
                }
                static void sized(String bits) throws Exception { of(System.getProperty("family"), bits); }
                static void digest() throws Exception { sized("-256"); }
                """);
    }

    /** A name put together from parts chosen in two places is the outermost caller's, where all of it is settled (D31). */
    @Test
    void nameOfPartsChosenInTwoPlaces() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), """
                static MessageDigest of(String family, String bits) throws Exception {
                    return MessageDigest.getInstance(family + bits);
                }
                static void sized(String family) throws Exception { of(family, "-256"); }
                static void digest() throws Exception { sized("SHA"); }
                """);
    }

    /** A name chosen by what an enum constant is called. */
    @Test
    @Disabled("P50 in docs/roadmap.md: the name of an enum constant isn't followed")
    void nameOfAnEnumConstant() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), """
                enum Alg { PS256, PS512 }
                static void of(String alg) throws Exception {
                    MessageDigest.getInstance(alg.equals("PS256") ? "SHA-256" : "SHA-512");
                }
                static void digest() throws Exception { of(Alg.PS256.toString()); }
                """);
    }

    /** A name chosen by a boolean: the caller decides it. */
    @Test
    void nameChosenByABoolean() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), """
                static void of(boolean strong) throws Exception { MessageDigest.getInstance(strong ? "SHA-256" : "MD5"); }
                static void digest() throws Exception { of(true); }
                """);
    }

    /** A row of a table picked by the key a caller passes. */
    @Test
    void rowOfACallersKey() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), """
                static class Md { final String alg; Md(String a) { alg = a; } }
                static final Map<String, Md> TABLE = new HashMap<>();
                static void fill() { TABLE.put("u1", new Md("SHA-256")); TABLE.put("u2", new Md("MD5")); }
                static void of(String uri) throws Exception { MessageDigest.getInstance(TABLE.get(uri).alg); }
                static void digest() throws Exception { of("u1"); }
                """);
    }

    /** As rowOfACallersKey, where another caller's key isn't known: that one may pick any row. */
    @Test
    void rowOfACallersKeyAndOfAny() throws Exception {
        assertAssets(List.of("MD5 in fill", "SHA-256 in digest", "SHA-256 in fill"), """
                static class Md { final String alg; Md(String a) { alg = a; } }
                static final Map<String, Md> TABLE = new HashMap<>();
                static void fill() { TABLE.put("u1", new Md("SHA-256")); TABLE.put("u2", new Md("MD5")); }
                static void of(String uri) throws Exception { MessageDigest.getInstance(TABLE.get(uri).alg); }
                static void digest() throws Exception { of("u1"); }
                static void any() throws Exception { of(System.getProperty("uri")); }
                """);
    }

    /**
     * As rowOfACallersKeyAndOfAny, used through two more methods: the caller whose key isn't known may encrypt with
     * any row, which must not go with what the other picks.
     */
    @Test
    void rowOfACallersKeyAndOfAnyUsedOnTheWay() throws Exception {
        assertEquals(List.of("AES-CBC [encrypt, decrypt] in fill", "AES-CBC [encrypt] in known",
                "DES-56-CBC [encrypt, decrypt] in fill"), functions("""
                        static class Alg { final String name; Alg(String n) { name = n; } }
                        static final Map<String, Alg> TABLE = new HashMap<>();
                        static void fill() {
                            TABLE.put("u1", new Alg("AES/CBC/NoPadding"));
                            TABLE.put("u2", new Alg("DES/CBC/NoPadding"));
                        }
                        static Cipher make(String uri) throws Exception { return Cipher.getInstance(TABLE.get(uri).name); }
                        static void encrypt(String uri, Key k) throws Exception { make(uri).init(Cipher.ENCRYPT_MODE, k); }
                        static void decrypt(String uri, Key k) throws Exception { make(uri).init(Cipher.DECRYPT_MODE, k); }
                        static void known(Key k) throws Exception { encrypt("u1", k); }
                        static void any(Key k) throws Exception { encrypt(System.getProperty("uri"), k); }
                        static void any2(Key k) throws Exception { decrypt(System.getProperty("uri"), k); }
                        """));
    }

    /** As rowOfACallersKey, the name looked up passed on to a helper. */
    @Test
    void rowOfACallersKeyPassedOn() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), """
                static class Md { final String alg; Md(String a) { alg = a; } }
                static final Map<String, Md> TABLE = new HashMap<>();
                static void fill() { TABLE.put("u1", new Md("SHA-256")); TABLE.put("u2", new Md("MD5")); }
                static void of(String name) throws Exception { MessageDigest.getInstance(name); }
                static void byUri(String uri) throws Exception { of(TABLE.get(uri).alg); }
                static void digest() throws Exception { byUri("u1"); }
                """);
    }

    /** A key the table isn't known to have: none of its rows' names, but not that there's none. */
    @Test
    void noRowOfACallersKey() throws Exception {
        assertAssets(List.of("unknown in digest, open"), """
                static class Md { final String alg; Md(String a) { alg = a; } }
                static final Map<String, Md> TABLE = new HashMap<>();
                static void fill() { TABLE.put("u1", new Md("SHA-256")); TABLE.put("u2", new Md("MD5")); }
                static void of(String uri) throws Exception { MessageDigest.getInstance(TABLE.get(uri).alg); }
                static void digest() throws Exception { of("u3"); }
                """);
    }

    /** A boolean a caller doesn't know: either name, where it's passed. */
    @Test
    void nameChosenByAnUnknownBoolean() throws Exception {
        assertAssets(List.of("MD5 in digest, open", "SHA-256 in digest, open"), """
                static void of(boolean strong) throws Exception { MessageDigest.getInstance(strong ? "SHA-256" : "MD5"); }
                static void digest() throws Exception { of(Boolean.getBoolean("strong")); }
                """);
    }

    /** A boolean decides, and an object gives one of the names: only names of objects given count. */
    @Test
    void nameOfAnObjectChosenByABoolean() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), """
                interface Conf { String alg(); }
                static class Sha implements Conf { public String alg() { return "SHA-256"; } }
                static class Md implements Conf { public String alg() { return "MD5"; } }
                static void of(Conf c, boolean own) throws Exception { MessageDigest.getInstance(own ? c.alg() : "SHA-1"); }
                static void digest() throws Exception { of(new Sha(), true); }
                static Conf other() { return new Md(); }
                """);
    }

    /** A boolean a caller passes says whether the name is the one it passes, too, or a constant. */
    @Test
    void givenNameOrConstantChosenByABoolean() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), """
                static void of(String name, boolean own) throws Exception { MessageDigest.getInstance(own ? name : "MD5"); }
                static void digest() throws Exception { of("SHA-256", true); }
                """);
    }

    /** A default used only where no name is given: by the caller passing {@code null}. */
    @Test
    void defaultNameWhereNoneIsGiven() throws Exception {
        assertAssets(List.of("MD5 in digest", "SHA-256 in digest2"), """
                static void of(String name) throws Exception {
                    MessageDigest.getInstance(name != null ? name : "SHA-256");
                }
                static void digest() throws Exception { of("MD5"); }
                static void digest2() throws Exception { of(null); }
                """);
    }

    /** A default every caller gives a name instead of isn't used. */
    @Test
    void defaultNameNoCallerUses() throws Exception {
        assertAssets(List.of("MD5 in digest"), """
                static void of(String name) throws Exception {
                    MessageDigest.getInstance(name != null ? name : "SHA-256");
                }
                static void digest() throws Exception { of("MD5"); }
                """);
    }

    /** A default where a caller's name isn't known: it may be used. */
    @Test
    void defaultNameWhereTheGivenOneIsUnknown() throws Exception {
        assertAssets(List.of("SHA-256 in digest, open", "unknown in digest, open"), """
                static void of(String name) throws Exception {
                    MessageDigest.getInstance(name != null ? name : "SHA-256");
                }
                static void digest() throws Exception { of(System.getProperty("a")); }
                """);
    }

    /** A default of a method nothing calls. */
    @Test
    void defaultNameOfAMethodNotCalled() throws Exception {
        assertAssets(List.of("SHA-256 in of, open"), """
                static void of(String name) throws Exception {
                    MessageDigest.getInstance(name != null ? name : "SHA-256");
                }
                """);
    }

    /** As defaultNameWhereNoneIsGiven, where a caller's boolean has a say, too. */
    @Test
    void defaultNameWhereNoneIsGivenAndABooleanChooses() throws Exception {
        assertAssets(List.of("MD5 in digest2", "SHA-256 in digest"), """
                static void of(String name, boolean strong) throws Exception {
                    MessageDigest.getInstance(name != null ? name : strong ? "SHA-256" : "MD5");
                }
                static void digest() throws Exception { of(null, true); }
                static void digest2() throws Exception { of(null, false); }
                """);
    }

    /** A default instead of the name an object is given, which is its class's own default. */
    @Test
    void defaultNameInsteadOfAnObjectsField() throws Exception {
        assertAssets(List.of("MD5 in use"), """
                static class Conf { String alg = "MD5"; void use() throws Exception { of(alg); } }
                static void of(String name) throws Exception {
                    MessageDigest.getInstance(name != null ? name : "SHA-256");
                }
                static void digest() throws Exception { new Conf().use(); }
                """);
    }

    /** Only parameters that decide the name are followed to the callers: part of it, and what selects it. */
    @Test
    void parametersDecidingTheName() throws Exception {
        assertAssets(List.of("AES in caller2", "AES-GCM in caller"), """
                static void encrypt(byte[] data, String alg, boolean strong, Object log) throws Exception {
                    System.out.println(log);
                    Cipher.getInstance(strong ? alg + "/GCM/NoPadding" : "AES").doFinal(data);
                }
                static void caller() throws Exception { encrypt(new byte[1], "AES", true, "log"); }
                static void caller2() throws Exception { encrypt(new byte[2], "DES", false, null); }
                """);
    }

    /** As givenNameOrConstantChosenByABoolean: a name given with {@code false} isn't used, and the constant is. */
    @Test
    void givenNamesAndWhetherToUseThem() throws Exception {
        assertAssets(List.of("MD5 in digest2", "SHA-256 in digest"), """
                static void of(String name, boolean own) throws Exception { MessageDigest.getInstance(own ? name : "MD5"); }
                static void digest() throws Exception { of("SHA-256", true); }
                static void digest2() throws Exception { of("SHA-1", false); }
                """);
    }

    /** As givenNameOrConstantChosenByABoolean, where one caller's name and another's boolean aren't known. */
    @Test
    void givenNameOrConstantOfWhichOneIsUnknown() throws Exception {
        assertAssets(List.of("MD5 in digest2, open", "SHA-1 in digest2, open", "unknown in digest, open"), """
                static void of(String name, boolean own) throws Exception { MessageDigest.getInstance(own ? name : "MD5"); }
                static void digest() throws Exception { of(System.getProperty("a"), true); }
                static void digest2() throws Exception { of("SHA-1", Boolean.getBoolean("b")); }
                """);
    }

    /** An object's name or a constant, as a caller's boolean says. */
    @Test
    void nameOfAnObjectOrConstantChosenByABoolean() throws Exception {
        assertAssets(List.of("SHA-256 in <clinit>"), """
                static class Conf { final String alg; Conf(String a) { alg = a; } }
                static final Conf OWN = new Conf("SHA-256");
                static void of(boolean own) throws Exception { MessageDigest.getInstance(own ? OWN.alg : "MD5"); }
                static void digest() throws Exception { of(true); }
                """);
    }

    /** As nameOfAnObjectOrConstantChosenByABoolean, the other way round. */
    @Test
    void constantInsteadOfTheNameOfAnObject() throws Exception {
        assertAssets(List.of("MD5 in digest"), """
                static class Conf { final String alg; Conf(String a) { alg = a; } }
                static final Conf OWN = new Conf("SHA-256");
                static void of(boolean own) throws Exception { MessageDigest.getInstance(own ? OWN.alg : "MD5"); }
                static void digest() throws Exception { of(false); }
                """);
    }

    /** Two methods calling each other, one passing on its own name or an object's, as its caller's kind says: it has to end. */
    @Test
    @Timeout(60)
    void nameOfAnObjectChosenByAKindInARecursion() throws Exception {
        assertAssets(List.of("MD5 in digest", "SHA-256 in <clinit>"), """
                static class Conf { final String alg; Conf(String a) { alg = a; } }
                static final Conf OWN = new Conf("SHA-256");
                static void of(String name, int kind, int n) throws Exception {
                    MessageDigest.getInstance(name);
                    if (n > 0) again(name, kind, n - 1);
                }
                static void again(String name, int kind, int n) throws Exception {
                    of(kind == 1 ? name : kind == 2 ? "SHA-384" : OWN.alg, kind, n);
                }
                static void digest() throws Exception { of("MD5", 3, 3); }
                """);
    }

    /** As nameOfAnObjectPassedToAHelper, where a caller doesn't know the object: its name may be any of the class's. */
    @Test
    void nameOfAnObjectOneCallerDoesNotKnowPassedToAHelper() throws Exception {
        assertAssets(List.of("MD5 in use", "SHA-256 in use"), """
                interface Conf { String alg(); }
                static class Sha implements Conf { public String alg() { return "SHA-256"; } }
                static class Md implements Conf { public String alg() { return "MD5"; } }
                static void of(String name) throws Exception { MessageDigest.getInstance(name); }
                static void use(Conf c) throws Exception { of(c.alg()); }
                static void digest() throws Exception { use(new Sha()); }
                static void digest2(List<Conf> all) throws Exception { use(all.get(0)); }
                static Conf other() { return new Md(); }
                """);
    }

    /** The name an object gives, passed on to a helper: only the objects given count. */
    @Test
    void nameOfAnObjectPassedToAHelper() throws Exception {
        assertAssets(List.of("SHA-256 in use"), """
                interface Conf { String alg(); }
                static class Sha implements Conf { public String alg() { return "SHA-256"; } }
                static class Md implements Conf { public String alg() { return "MD5"; } }
                static void of(String name) throws Exception { MessageDigest.getInstance(name); }
                static void use(Conf c) throws Exception { of(c.alg()); }
                static void digest() throws Exception { use(new Sha()); }
                static Conf other() { return new Md(); }
                """);
    }

    /** As nameOfAnObjectPassedToAHelper, of a method subclasses implement. */
    @Test
    void nameOfThisPassedToAHelper() throws Exception {
        assertAssets(List.of("SHA-256 in hash"), """
                static abstract class Hash {
                    abstract String alg();
                    void hash() throws Exception { of(alg()); }
                    static void of(String name) throws Exception { MessageDigest.getInstance(name); }
                }
                static class Sha extends Hash { String alg() { return "SHA-256"; } }
                static class Md extends Hash { String alg() { return "MD5"; } }
                static void digest() throws Exception { new Sha().hash(); }
                static Hash other() { return new Md(); }
                """);
    }

    /** An object used for one of two kinds only, given with the kind. */
    @Test
    void objectAndConstantGivenTogether() throws Exception {
        assertAssets(List.of("SHA-1 in digest2", "SHA-256 in digest"), """
                interface Conf { String alg(); }
                static class Sha implements Conf { public String alg() { return "SHA-256"; } }
                static class Md implements Conf { public String alg() { return "MD5"; } }
                static void of(Conf c, String kind) throws Exception {
                    MessageDigest.getInstance(kind.equals("own") ? c.alg() : "SHA-1");
                }
                static void digest() throws Exception { of(new Sha(), "own"); }
                static void digest2() throws Exception { of(new Md(), "default"); }
                """);
    }

    /** The JDK may call one of a helper's callers with an object of its own: nothing calls that in the program. */
    @Test
    void objectPassedOnByAMethodTheJdkCalls() throws Exception {
        assertAssets(List.of("MD5 in digest", "SHA-256 in digest"), """
                interface Conf { String alg(); }
                static class Sha implements Conf { public String alg() { return "SHA-256"; } }
                static class Md implements Conf { public String alg() { return "MD5"; } }
                static class Each implements java.util.function.Consumer<Conf> {
                    public void accept(Conf c) { digest(c); }
                }
                static void digest(Conf c) {
                    try { MessageDigest.getInstance(c.alg()); } catch (Exception e) { throw new RuntimeException(e); }
                }
                static void sha() { digest(new Sha()); }
                static void each(List<Conf> all) { all.forEach(new Each()); }
                """);
    }

    /**
     * A method calling itself with a longer name each time: how often isn't known, so neither are the names after the first.
     */
    @Test
    void nameGrowingInARecursion() throws Exception {
        assertAssets(List.of("-256 in digest", "SHA-256 in digest", "unknown in of, open"), """
                static void of(String name, int n) throws Exception {
                    if (n == 0) { MessageDigest.getInstance(name); } else { of("SHA" + name, n - 1); }
                }
                static void digest() throws Exception { of("-256", 1); }
                """);
    }

    /** A method calling itself with another name for the one given: the last is known, as it stays the same. */
    @Test
    void nameTranslatedInARecursion() throws Exception {
        assertAssets(List.of("SHA-256 in digest", "strong in digest"), """
                static void of(String name, int n) throws Exception {
                    if (n == 0) {
                        MessageDigest.getInstance(name);
                    } else {
                        of(name.equals("strong") ? "SHA-256" : "SHA-256".equals(name) ? "SHA-256" : "MD5", n - 1);
                    }
                }
                static void digest() throws Exception { of("strong", 1); }
                """);
    }

    /**
     * What's given comes down two ways, and each makes another choice of it: the caller giving it decides, not those
     * translating
     * it (D31).
     */
    @Test
    void nameChosenOnEachWayDown() throws Exception {
        assertAssets(List.of("MD5 in digest", "SHA-256 in digest"), """
                static MessageDigest of(String kind) throws Exception {
                    return MessageDigest.getInstance(kind.equals("strong") ? "SHA-256" : "MD5");
                }
                static void first(String kind) throws Exception { of(kind.equals("a") ? "strong" : "weak"); }
                static void second(String kind) throws Exception { of(kind.equals("a") ? "weak" : "strong"); }
                static void both(String kind) throws Exception { first(kind); second(kind); }
                static void digest() throws Exception { both("a"); }
                """);
    }

    /**
     * The method choosing calls itself, as a token asking the one it wraps for its key: it's still given what its caller
     * passes.
     */
    @Test
    void nameChosenByAMethodCallingItself() throws Exception {
        assertAssets(List.of("MD5 in digest"), """
                static MessageDigest of(String kind, int wrapped) throws Exception {
                    if (wrapped > 0) {
                        return of(kind, wrapped - 1);
                    }
                    return MessageDigest.getInstance(kind.equals("strong") ? "SHA-256" : "MD5");
                }
                static void digest(int wrapped) throws Exception { of("weak", wrapped); }
                """);
    }

    @Test
    @Disabled("P27 in docs/roadmap.md: operations on strings that aren't folded")
    void nameBuiltFormattedOrReplaced() throws Exception {
        assertAssets(List.of("SHA-224 in built", "SHA-256 in replaced", "SHA-384 in formatted"),
                """
                        static void built() throws Exception { MessageDigest.getInstance(new StringBuilder("SHA-").append(224).toString()); }
                        static void formatted() throws Exception { MessageDigest.getInstance(String.format("SHA-%d", 384)); }
                        static void replaced() throws Exception { MessageDigest.getInstance("SHA_256".replace('_', '-')); }
                        """);
    }

    @Test
    void nameFromAnInheritedMethod() throws Exception {
        assertAssets(List.of("SHA-256 in ofStatic", "SHA-384 in ofFinal"), """
                static class Base {
                    private String name = "SHA-384";
                    static String alg() { return "SHA-256"; }
                    final String name() { return name; }
                }
                static class Sub extends Base { }
                static void ofStatic() throws Exception { MessageDigest.getInstance(Sub.alg()); }
                static void ofFinal(Sub sub) throws Exception { MessageDigest.getInstance(sub.name()); }
                """);
    }

    @Test
    void nameFromTheSuperclass() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), """
                static class Base { String alg() { return "SHA-256"; } }
                static class Sub extends Base { String alg() { return super.alg(); } }
                static void digest() throws Exception { MessageDigest.getInstance(new Sub().alg()); }
                """);
    }

    @Test
    void nameSetByAnInheritedSetter() throws Exception {
        assertAssets(List.of("SHA-256 in digest"),
                """
                        static class Base {
                            String alg;
                            void alg(String alg) { this.alg = alg; }
                            String alg() { return alg; }
                        }
                        static class Sub extends Base { }
                        static void digest() throws Exception { Sub s = new Sub(); s.alg("SHA-256"); MessageDigest.getInstance(s.alg()); }
                        static void label() { Sub s = new Sub(); s.alg("MD5"); System.out.println(s.alg()); }
                        """);
    }

    @Test
    void nameFromADefaultMethod() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), """
                interface Named { default String alg() { return "SHA-256"; } }
                static class Impl implements Named { }
                static void digest() throws Exception { MessageDigest.getInstance(new Impl().alg()); }
                """);
    }

    @Test
    void namePassedToAnotherImplementation() throws Exception {
        assertAssets(List.of("SHA-256 in digest"),
                """
                        interface Sink { void accept(String s) throws Exception; }
                        static class Hash implements Sink { public void accept(String s) throws Exception { MessageDigest.getInstance(s); } }
                        static class Print implements Sink { public void accept(String s) { System.out.println(s); } }
                        static void digest() throws Exception { Sink s = new Hash(); s.accept("SHA-256"); }
                        static void print() throws Exception { Sink s = new Print(); s.accept("MD5"); }
                        """);
    }

    /** As Bouncy Castle's key stores make a MAC: the helper's class inherits the method, which isn't told the name. */
    @Test
    void unknownNamePassedToAHelper() throws Exception {
        // Any.mac is called by nothing
        assertAssets(List.of("unknown in calc, open", "unknown in mac, open"), """
                interface Helper { Mac mac(String n) throws Exception; }
                static class Any implements Helper { public Mac mac(String n) throws Exception { return Mac.getInstance(n); } }
                static class Of implements Helper {
                    private final Provider p;
                    Of(Provider p) { this.p = p; }
                    public Mac mac(String n) throws Exception { return Mac.getInstance(n, p); }
                }
                static class Fixed extends Of { Fixed() { super(Security.getProvider("BC")); } }
                private final Helper helper = new Fixed();
                byte[] calc(java.util.Map<String, String> m) throws Exception { return helper.mac(m.get("a")).doFinal(); }
                """);
    }

    @Test
    void namePassedThroughASubclassInterface() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), """
                interface Sink { void accept(String s) throws Exception; }
                static class Hash { public void accept(String s) throws Exception { MessageDigest.getInstance(s); } }
                static class HashSink extends Hash implements Sink { }
                static void digest(Sink s) throws Exception { s.accept("SHA-256"); }
                static void make() throws Exception { digest(new HashSink()); }
                """);
    }

    @Test
    void methodTheJdkCallsThroughASubclassInterface() throws Exception {
        assertAssets(List.of("SHA-256 in <init>"), """
                static class Base {
                    private final String alg;
                    Base(String alg) { this.alg = alg; }
                    public void run() { try { MessageDigest.getInstance(alg); } catch (Exception e) { } }
                }
                static class Task extends Base implements Runnable { Task() { super("SHA-256"); } }
                static void start() { new Thread(new Task()).start(); }
                """);
    }

    @Test
    @Disabled("docs/roadmap.md, P28: a JDK interface's method called by the program")
    void namePassedThroughAJdkInterface() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), """
                static class Hash implements java.util.function.Consumer<String> {
                    public void accept(String s) { try { MessageDigest.getInstance(s); } catch (Exception e) { } }
                }
                static void digest() { java.util.function.Consumer<String> c = new Hash(); c.accept("SHA-256"); }
                """);
    }

    @Test
    void nameFromAGetterThatCouldBeOverridden() throws Exception {
        assertAssets(List.of("SHA-256 in make"), """
                static class Conf {
                    private final String alg;
                    Conf(String alg) { this.alg = alg; }
                    public String alg() { return alg; }
                }
                static void digest(Conf c) throws Exception { MessageDigest.getInstance(c.alg()); }
                static void make() throws Exception { digest(new Conf("SHA-256")); }
                """);
    }

    @Test
    @Disabled("docs/design-modelling.md, what a call runs: a method that could be overridden")
    void nameFromOneOfTwoObjects() throws Exception {
        assertAssets(List.of("SHA-256 in digest", "SHA-512 in digest"), """
                interface Named { String alg(); }
                static class Two implements Named { private String alg = "SHA-256"; public String alg() { return alg; } }
                static class Five implements Named { private String alg = "SHA-512"; public String alg() { return alg; } }
                static void digest(boolean two) throws Exception {
                    Named n = two ? new Two() : new Five();
                    MessageDigest.getInstance(n.alg());
                }
                """);
    }

    /** Only what's passed: no caller gives an object of the subclass. */
    @Test
    void nameFromAnObjectPassedOn() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), """
                interface Named { String alg(); }
                static class Sha implements Named { public String alg() { return "SHA-256"; } }
                static class Md implements Named { public String alg() { return "MD5"; } }
                static void digest(Named n) throws Exception { MessageDigest.getInstance(nameOf(n)); }
                static String nameOf(Named n) { return n.alg(); }
                static void between(Named n) throws Exception { digest(n); }
                static void make() throws Exception { between(new Sha()); }
                static void label() { System.out.println(new Md().alg()); }
                """);
    }

    /** Of each object passed, and no other of the type. */
    @Test
    void namesFromTheObjectsPassed() throws Exception {
        assertAssets(List.of("AES-CTR in cipher", "AES-GCM in cipher"), """
                interface Mode { String name(); }
                static class Gcm implements Mode { public String name() { return "AES/GCM/NoPadding"; } }
                static class Ctr implements Mode { public String name() { return "AES/CTR/NoPadding"; } }
                static class Ecb implements Mode { public String name() { return "AES/ECB/NoPadding"; } }
                static void cipher(Mode m) throws Exception { Cipher.getInstance(m.name()); }
                static void both() throws Exception { cipher(new Gcm()); cipher(new Ctr()); }
                """);
    }

    /** It may be of any class there. */
    @Test
    void nameFromAnObjectOneCallerDoesNotKnow() throws Exception {
        assertAssets(List.of("MD5 in digest", "SHA-256 in digest"), """
                interface Named { String alg(); }
                static class Sha implements Named { public String alg() { return "SHA-256"; } }
                static class Md implements Named { public String alg() { return "MD5"; } }
                static void digest(Named n) throws Exception { MessageDigest.getInstance(n.alg()); }
                static void make() throws Exception { digest(new Sha()); }
                static void from(List<Named> l) throws Exception { digest(l.get(0)); }
                """);
    }

    @Test
    @Disabled("P36 in docs/roadmap.md: what's stored for one object's class isn't applied")
    void nameKeptFromAGetterThatIsOverridden() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), """
                static abstract class Algorithm {
                    private String kept;
                    abstract String alg();
                    void init() { kept = alg(); }
                    void digest() throws Exception { MessageDigest.getInstance(kept); }
                }
                static class Sha extends Algorithm { String alg() { return "SHA-256"; } }
                static class Md extends Algorithm { String alg() { return "MD5"; } }
                static void make() throws Exception { Algorithm a = new Sha(); a.init(); a.digest(); }
                """);
    }

    @Test
    void nameFromALambda() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), """
                interface Named { String alg(); }
                static class Md implements Named { public String alg() { return "MD5"; } }
                static void label() { System.out.println(new Md().alg()); }
                static void digest(Named n) throws Exception { MessageDigest.getInstance(n.alg()); }
                static void make() throws Exception { digest(() -> "SHA-256"); }
                """);
    }

    @Test
    void nameFromAMethodReference() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), """
                interface Named { String alg(); default String name() { return alg(); } }
                static class Md implements Named { public String alg() { return "MD5"; } }
                static void label() { System.out.println(new Md().alg()); }
                static void digest(Named n) throws Exception { MessageDigest.getInstance(n.alg()); }
                static String sha() { return "SHA-256"; }
                static void make() throws Exception { digest(App::sha); }
                """);
    }

    /** What the lambda captures isn't followed into it, but said to be missing. */
    @Test
    void nameFromALambdaCapturingIt() throws Exception {
        assertAssets(List.of("unknown in digest, open"), """
                interface Named { String alg(); default String name() { return alg(); } }
                static class Md implements Named { public String alg() { return "MD5"; } }
                static void label() { System.out.println(new Md().alg()); }
                static void digest(Named n) throws Exception { MessageDigest.getInstance(n.alg()); }
                static void make(String name) throws Exception { digest(() -> name); }
                """);
    }

    /** Not known which is passed: the lambda's counts like the class's. */
    @Test
    void nameFromALambdaOrAnObject() throws Exception {
        assertAssets(List.of("MD5 in digest", "SHA-256 in digest"), """
                interface Named { String alg(); default String name() { return alg(); } }
                static class Md implements Named { public String alg() { return "MD5"; } }
                static void label() { System.out.println(new Md().alg()); }
                static void digest(Named n) throws Exception { MessageDigest.getInstance(n.alg()); }
                static void make() throws Exception { digest(() -> "SHA-256"); digest(new Md()); }
                """);
    }

    @Test
    void nameFromASupplier() throws Exception {
        assertAssets(List.of("SHA-256 in make"), """
                static void make() throws Exception {
                    java.util.function.Supplier<String> s = () -> "SHA-256";
                    MessageDigest.getInstance(s.get());
                }
                """);
    }

    @Test
    @Disabled("P38 in docs/roadmap.md: an object taken from a field")
    void nameFromAnObjectKeptInAField() throws Exception {
        assertAssets(List.of("SHA-256 in use"), """
                interface Named { String alg(); }
                static class Sha implements Named { public String alg() { return "SHA-256"; } }
                static class Md implements Named { public String alg() { return "MD5"; } }
                static void label() { System.out.println(new Md().alg()); }
                static class User {
                    private final Named n;
                    User(Named n) { this.n = n; }
                    void use() throws Exception { MessageDigest.getInstance(n.alg()); }
                }
                static void make() throws Exception { new User(new Sha()).use(); }
                """);
    }

    @Test
    @Disabled("P38 in docs/roadmap.md: an object taken from a list")
    void nameFromAnObjectInAList() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), """
                interface Named { String alg(); }
                static class Sha implements Named { public String alg() { return "SHA-256"; } }
                static class Md implements Named { public String alg() { return "MD5"; } }
                static void label() { System.out.println(new Md().alg()); }
                static void digest(Named n) throws Exception { MessageDigest.getInstance(n.alg()); }
                static void make() throws Exception {
                    java.util.List<Named> l = new java.util.ArrayList<>();
                    l.add(new Sha());
                    for (Named n : l) digest(n);
                }
                """);
    }

    @Test
    @Disabled("P38 in docs/roadmap.md: an object taken from an array")
    void nameFromAnObjectInAnArray() throws Exception {
        assertAssets(List.of("SHA-256 in all"), """
                interface Named { String alg(); }
                static class Sha implements Named { public String alg() { return "SHA-256"; } }
                static class Md implements Named { public String alg() { return "MD5"; } }
                static void label() { System.out.println(new Md().alg()); }
                static void all(Named[] n) throws Exception { MessageDigest.getInstance(n[0].alg()); }
                static void make() throws Exception { all(new Named[] { new Sha() }); }
                """);
    }

    @Test
    @Disabled("P16 in docs/roadmap.md: the arguments of a call in a caller")
    void nameACallerAsksItsObjectFor() throws Exception {
        assertAssets(List.of("SHA-256 in use"), """
                interface Named { String alg(); }
                static class Sha implements Named { public String alg() { return "SHA-256"; } }
                static class Md implements Named { public String alg() { return "MD5"; } }
                static void label() { System.out.println(new Md().alg()); }
                static void md(String a) throws Exception { MessageDigest.getInstance(a); }
                static void use(Named n) throws Exception { md(n.alg()); }
                static void make() throws Exception { use(new Sha()); }
                """);
    }

    @Test
    @Disabled("P39 in docs/roadmap.md: a class doesn't decide branches")
    void nameChosenByClass() throws Exception {
        assertAssets(List.of("SHA-256 in pick"), """
                interface Named { String alg(); }
                static class Sha implements Named { public String alg() { return "SHA-256"; } }
                static class Md implements Named { public String alg() { return "MD5"; } }
                static void label() { System.out.println(new Md().alg()); }
                static void pick(Named n) throws Exception { MessageDigest.getInstance(n instanceof Sha ? "SHA-256" : "MD5"); }
                static void make() throws Exception { pick(new Sha()); }
                """);
    }

    @Test
    void nameFromAnObjectPassedOnFourTimes() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), """
                interface Named { String alg(); }
                static class Sha implements Named { public String alg() { return "SHA-256"; } }
                static class Md implements Named { public String alg() { return "MD5"; } }
                static void label() { System.out.println(new Md().alg()); }
                static void digest(Named n) throws Exception { MessageDigest.getInstance(n.alg()); }
                static void d2(Named n) throws Exception { digest(n); }
                static void d3(Named n) throws Exception { d2(n); }
                static void d4(Named n) throws Exception { d3(n); }
                static void make() throws Exception { d4(new Sha()); }
                """);
    }

    @Test
    void helperGivenTheSameObjectByManyCallers() throws Exception {
        final String callers = IntStream.range(0, 40).mapToObj(i -> "static void c" + i
                + "() throws Exception { digest(new Sha()); }\n").collect(Collectors.joining());
        assertAssets(List.of("SHA-256 in digest"), """
                static abstract class Named { abstract String alg(); }
                static class Sha extends Named { String alg() { return "SHA-256"; } }
                static class Md extends Named { String alg() { return "MD5"; } }
                static void label() { System.out.println(new Md().alg()); }
                static void digest(Named n) throws Exception { MessageDigest.getInstance(n.alg()); }
                """ + callers);
    }

    @Test
    void helperGivenObjectsOfManyClasses() throws Exception {
        // more classes than are told apart: their names are found all the same
        final String classes = IntStream.range(0, 20).mapToObj(i -> "static class N" + i
                + " extends Named { String alg() { return \"SHA-" + (i % 2 == 0 ? "256" : "512") + "\"; } }\n"
                + "static void c" + i + "() throws Exception { digest(new N" + i + "()); }\n").collect(Collectors.joining());
        assertAssets(List.of("SHA-256 in digest", "SHA-512 in digest"), """
                static abstract class Named { abstract String alg(); }
                static class Sha extends Named { String alg() { return "SHA-256"; } }
                static class Md extends Named { String alg() { return "MD5"; } }
                static void label() { System.out.println(new Md().alg()); }
                static void digest(Named n) throws Exception { MessageDigest.getInstance(n.alg()); }
                """ + classes);
    }

    @Test
    void nameFromAnObjectAMethodCallingItselfPassesOn() throws Exception {
        assertAssets(List.of("SHA-256 in digest"), """
                static abstract class Named { abstract String alg(); }
                static class Sha extends Named { String alg() { return "SHA-256"; } }
                static class Md extends Named { String alg() { return "MD5"; } }
                static void label() { System.out.println(new Md().alg()); }
                static void digest(Named n, int times) throws Exception {
                    MessageDigest.getInstance(n.alg());
                    if (times > 0) digest(n, times - 1);
                }
                static void make() throws Exception { digest(new Sha(), 3); }
                """);
    }

    @Test
    void nameFromAnObjectAMethodNothingCallsPassesOn() throws Exception {
        // no caller gives it an object, so only make's counts
        assertAssets(List.of("SHA-256 in digest"), """
                static abstract class Named { abstract String alg(); }
                static class Sha extends Named { String alg() { return "SHA-256"; } }
                static class Md extends Named { String alg() { return "MD5"; } }
                static void label() { System.out.println(new Md().alg()); }
                static void digest(Named n) throws Exception { MessageDigest.getInstance(n.alg()); }
                static void nobody(Named n) throws Exception { digest(n); }
                static void make() throws Exception { digest(new Sha()); }
                """);
    }

    @Test
    void nameOfThisPassedOnThroughItsMethods() throws Exception {
        assertAssets(List.of("SHA-256 in run"), """
                static abstract class Task {
                    abstract String alg();
                    void start() throws Exception { open(); }
                    void open() throws Exception { go(); }
                    void go() throws Exception { step(); }
                    void step() throws Exception { run(); }
                    void run() throws Exception { MessageDigest.getInstance(alg()); }
                }
                static class Sha extends Task { String alg() { return "SHA-256"; } }
                static class Md extends Task { String alg() { return "MD5"; } }
                static void label() { System.out.println(new Md().alg()); }
                static void make() throws Exception { new Sha().start(); }
                """);
    }

    @Test
    void fieldOfAnObjectPassedOnToItsOwnMethod() throws Exception {
        assertAssets(List.of("SHA-256 in make"), """
                static class Conf {
                    private final String alg;
                    Conf(String alg) { this.alg = alg; }
                    void digest() throws Exception { MessageDigest.getInstance(alg); }
                }
                static void use(Conf c) throws Exception { c.digest(); }
                static void pass(Conf c) throws Exception { use(c); }
                static void make() throws Exception { pass(new Conf("SHA-256")); }
                static void other() { System.out.println(new Conf("MD5")); }
                """);
    }

    @Test
    void fieldOfAnObjectAFactoryMakesPassedOnToItsOwnMethod() throws Exception {
        // the one new is for both: which call of the factory returned it says what it's given
        assertAssets(List.of("SHA-256 in make"), """
                static class Conf {
                    private final String alg;
                    Conf(String alg) { this.alg = alg; }
                    void digest() throws Exception { MessageDigest.getInstance(alg); }
                }
                static Conf of(String alg) { return new Conf(alg); }
                static void use(Conf c) throws Exception { c.digest(); }
                static void make() throws Exception { use(of("SHA-256")); }
                static void other() { System.out.println(of("MD5")); }
                """);
    }

    @Test
    void fieldOfAnObjectOneCallerDoesNotKnow() throws Exception {
        assertAssets(List.of("MD5 in other", "SHA-256 in make"), """
                static class Conf {
                    private final String alg;
                    Conf(String alg) { this.alg = alg; }
                    void digest() throws Exception { MessageDigest.getInstance(alg); }
                }
                static void use(Conf c) throws Exception { c.digest(); }
                static void make() throws Exception { use(new Conf("SHA-256")); }
                static void from(List<Conf> l) throws Exception { use(l.get(0)); }
                static void other(List<Conf> l) { l.add(new Conf("MD5")); }
                """);
    }

    @Test
    void nameOfASubclassOverridingTheGetter() throws Exception {
        assertAssets(List.of("SHA-256 in make"), """
                static class Conf {
                    private final String alg;
                    Conf(String alg) { this.alg = alg; }
                    String alg() { return alg; }
                }
                static class Old extends Conf { Old() { super("x"); } String alg() { return "MD5"; } }
                static Conf other() { return new Old(); }
                static void digest(Conf c) throws Exception { MessageDigest.getInstance(c.alg()); }
                static void make() throws Exception { digest(new Conf("SHA-256")); }
                """);
    }

    @Test
    @Disabled("P1 in docs/roadmap.md: a name and a size of the same object aren't paired")
    void sizesOfTheObjectsNamingTheAlgorithms() throws Exception {
        assertAssets(List.of("AES-256 in gen", "Blowfish-128 in gen", "secret-key@AES-256 in gen",
                "secret-key@Blowfish-128 in gen"),
                """
                        interface Spec { String alg(); int size(); }
                        static class A implements Spec { public String alg() { return "AES"; } public int size() { return 256; } }
                        static class B implements Spec { public String alg() { return "Blowfish"; } public int size() { return 128; } }
                        static void gen(Spec s) throws Exception {
                            KeyGenerator g = KeyGenerator.getInstance(s.alg());
                            g.init(s.size());
                            g.generateKey();
                        }
                        static void make() throws Exception { gen(new A()); }
                        static void make2() throws Exception { gen(new B()); }
                        """);
    }

    /** A name and a size kept in two objects passed together: objects of the same classes are one input. */
    @Test
    @Disabled("P1 in docs/roadmap.md: which objects are passed together isn't kept, only their classes")
    void sizesOfObjectsPassedTogether() throws Exception {
        assertAssets(List.of("AES-256 in make", "Blowfish-128 in make2", "secret-key@AES-256 in make",
                "secret-key@Blowfish-128 in make2"),
                """
                        static class Name { final String alg; Name(String alg) { this.alg = alg; } }
                        static class Size { final int bits; Size(int bits) { this.bits = bits; } }
                        static void gen(Name n, Size s) throws Exception {
                            KeyGenerator g = KeyGenerator.getInstance(n.alg);
                            g.init(s.bits);
                            g.generateKey();
                        }
                        static void make() throws Exception { gen(new Name("AES"), new Size(256)); }
                        static void make2() throws Exception { gen(new Name("Blowfish"), new Size(128)); }
                        """);
    }

    /**
     * What a caller that never runs gives isn't told from what one that does gives (P41 in
     * docs/roadmap.md): at run time, only SHA-256 gets to the digest.
     */
    @Test
    void nameOfAnObjectGivenByWhatNeverRuns() throws Exception {
        assertAssets(List.of("MD5 in digest", "SHA-256 in digest"), """
                interface Named { String alg(); }
                static class Sha implements Named { public String alg() { return "SHA-256"; } }
                static class Md implements Named { public String alg() { return "MD5"; } }
                static void digest(Named n) throws Exception { MessageDigest.getInstance(n.alg()); }
                static void digests() throws Exception { digest(new Sha()); }
                static void unused() throws Exception { digest(new Md()); }
                """);
    }

    /** Settings nested three levels deep, each with a name of its own. */
    private static final String NESTED = """
            static class Md {
                private final String alg;
                Md(String alg) { this.alg = alg; }
                void md() throws Exception { MessageDigest.getInstance(alg); }
            }
            static Map<String, Object> settings() {
                Map<String, Object> l2 = new HashMap<>();
                l2.put("md", new Md("SHA-512"));
                Map<String, Object> l1 = new HashMap<>();
                l1.put("next", l2);
                l1.put("md", new Md("SHA-256"));
                Map<String, Object> l0 = new HashMap<>();
                l0.put("next", l1);
                l0.put("md", new Md("MD5"));
                return l0;
            }
            """;

    /** A map got from itself in a loop: its lookup's maps come from the lookup, which didn't end. */
    @Test
    void mapsWalkedDownByAConstantKey() throws Exception {
        assertAssets(List.of("MD5 in settings", "SHA-256 in settings", "SHA-512 in settings"), NESTED + """
                static void digest(int depth) throws Exception {
                    Map<String, Object> m = settings();
                    for (int i = 0; i < depth; i++) { m = (Map<String, Object>) m.get("next"); }
                    ((Md) m.get("md")).md();
                }
                """);
    }

    @Test
    void mapsWalkedDownByAnUnknownKey() throws Exception {
        assertAssets(List.of("MD5 in settings", "SHA-256 in settings", "SHA-512 in settings"), NESTED + """
                static void digest(String[] path) throws Exception {
                    Map<String, Object> m = settings();
                    for (String p : path) { m = (Map<String, Object>) m.get(p); }
                    ((Md) m.get("md")).md();
                }
                """);
    }

    /** Two levels down each time: never the second level's. */
    @Test
    void mapsWalkedDownInTurns() throws Exception {
        assertAssets(List.of("MD5 in settings", "SHA-512 in settings"), NESTED + """
                static void digest(String[] path) throws Exception {
                    Map<String, Object> m = settings();
                    for (String p : path) {
                        Map<String, Object> next = (Map<String, Object>) m.get(p);
                        m = (Map<String, Object>) next.get("next");
                    }
                    ((Md) m.get("md")).md();
                }
                """);
    }

    /**
     * WildFly's certificate builders: a default name put together from a digest's, which may be {@code null}, when none is set.
     * That
     * the digest's may be null isn't why the name isn't known, or it would be left out where another caller sets one.
     */
    @Test
    void defaultNamePutTogetherFromOneThatMayBeNull() throws Exception {
        assertAssets(List.of("RSA-PKCS1-1.5-SHA-1 in use", "SHA-1 in use", "unknown in encode, open"), """
                static class Builder {
                    String name; int size;
                    Builder(int size) { this.size = size; }
                    Builder name(String n) { name = n; return this; }
                    static String digest(int size) { return size < 2048 ? null : size < 3072 ? "SHA256" : "SHA512"; }
                    static String signature(int size) {
                        String d = digest(size);
                        return d == null ? null : d + "withRSA";
                    }
                    void build() throws Exception {
                        if (name == null) name = signature(size);
                        encode();
                    }
                    private void encode() throws Exception { Signature.getInstance(name); }
                }
                static void use(Key k) throws Exception {
                    new Builder(k.hashCode()).build();
                    new Builder(4096).name("SHA1withRSA").build();
                }
                """);
    }

    /**
     * Asserts the assets of a class using a library in another JAR, each as {@code <name> in <method>},
     * {@code , open} where it's said that it may be another.
     */
    /** A cipher initialized by an object the caller is given. */
    @Test
    void objectPassedThroughAnInterface() throws Exception {
        assertEquals(List.of("AES [encrypt] in run"), functions("""
                interface Init { void init(Cipher c, Key k) throws Exception; }
                static class Enc implements Init {
                    public void init(Cipher c, Key k) throws Exception { c.init(Cipher.ENCRYPT_MODE, k); }
                }
                static void run(Init i, Key k) throws Exception {
                    Cipher c = Cipher.getInstance("AES");
                    i.init(c, k);
                }
                static void encrypt(Key k) throws Exception { run(new Enc(), k); }
                """));
    }

    /** Of two implementations, callers give only the one encrypting. */
    @Test
    void objectPassedToTheImplementationGiven() throws Exception {
        assertEquals(List.of("AES [encrypt] in run"), functions("""
                interface Init { void init(Cipher c, Key k) throws Exception; }
                static class Enc implements Init {
                    public void init(Cipher c, Key k) throws Exception { c.init(Cipher.ENCRYPT_MODE, k); }
                }
                static class Dec implements Init {
                    public void init(Cipher c, Key k) throws Exception { c.init(Cipher.DECRYPT_MODE, k); }
                }
                static void run(Init i, Key k) throws Exception {
                    Cipher c = Cipher.getInstance("AES");
                    i.init(c, k);
                }
                static void encrypt(Key k) throws Exception { run(new Enc(), k); }
                static Init other() { return new Dec(); }
                """));
    }

    /** Callers give each of two factories to another method: what the one's cipher does isn't the other's. */
    @Test
    void objectsFromTheFactoriesGiven() throws Exception {
        assertEquals(List.of("AES [encrypt] in create", "DES-56 [decrypt] in create"), functions("""
                interface Factory { Cipher create() throws Exception; }
                static class Aes implements Factory {
                    public Cipher create() throws Exception { return Cipher.getInstance("AES"); }
                }
                static class Des implements Factory {
                    public Cipher create() throws Exception { return Cipher.getInstance("DES"); }
                }
                static void encrypt(Factory f, Key k) throws Exception { f.create().init(Cipher.ENCRYPT_MODE, k); }
                static void decrypt(Factory f, Key k) throws Exception { f.create().init(Cipher.DECRYPT_MODE, k); }
                static void both(Key k) throws Exception { encrypt(new Aes(), k); decrypt(new Des(), k); }
                """));
    }

    /** One helper initializes a cipher for encrypting and for decrypting, each of which another helper creates. */
    @Test
    void objectInitializedByOneHelperForBoth() throws Exception {
        assertEquals(List.of("AES [encrypt, decrypt] in create"), functions("""
                static Cipher create() throws Exception { return Cipher.getInstance("AES"); }
                static void init(Cipher c, int mode, Key k) throws Exception { c.init(mode, k); }
                static void encrypt(Key k) throws Exception { Cipher c = create(); init(c, Cipher.ENCRYPT_MODE, k); }
                static void decrypt(Key k) throws Exception { Cipher c = create(); init(c, Cipher.DECRYPT_MODE, k); }
                """));
    }

    /** The same through another helper in between. */
    @Test
    void objectInitializedByHelpersForBoth() throws Exception {
        assertEquals(List.of("AES [encrypt, decrypt] in create"), functions("""
                static Cipher create() throws Exception { return Cipher.getInstance("AES"); }
                static void init(Cipher c, int mode, Key k) throws Exception { c.init(mode, k); }
                static void between(Cipher c, int mode, Key k) throws Exception { init(c, mode, k); }
                static void encrypt(Key k) throws Exception { Cipher c = create(); between(c, Cipher.ENCRYPT_MODE, k); }
                static void decrypt(Key k) throws Exception { Cipher c = create(); between(c, Cipher.DECRYPT_MODE, k); }
                """));
    }

    /** The same with a lambda. */
    @Test
    void objectPassedToALambda() throws Exception {
        assertEquals(List.of("AES [encrypt] in run"), functions("""
                interface Init { void init(Cipher c, Key k) throws Exception; }
                static void run(Init i, Key k) throws Exception {
                    Cipher c = Cipher.getInstance("AES");
                    i.init(c, k);
                }
                static void encrypt(Key k) throws Exception { run((c, x) -> c.init(Cipher.ENCRYPT_MODE, x), k); }
                """));
    }

    /** A cipher initialized by a method a subclass implements. */
    @Test
    void objectPassedToAnOverriddenMethod() throws Exception {
        assertEquals(List.of("AES [encrypt] in run"), functions("""
                static abstract class Base {
                    void run(Key k) throws Exception {
                        Cipher c = Cipher.getInstance("AES");
                        init(c, k);
                    }
                    abstract void init(Cipher c, Key k) throws Exception;
                }
                static class Enc extends Base {
                    void init(Cipher c, Key k) throws Exception { c.init(Cipher.ENCRYPT_MODE, k); }
                }
                static void encrypt(Key k) throws Exception { new Enc().run(k); }
                """));
    }

    /** A cipher a subclass creates. */
    @Test
    void objectFromAnOverriddenMethod() throws Exception {
        assertEquals(List.of("AES [encrypt] in create"), functions("""
                static abstract class Base {
                    void run(Key k) throws Exception {
                        Cipher c = create();
                        c.init(Cipher.ENCRYPT_MODE, k);
                    }
                    abstract Cipher create() throws Exception;
                }
                static class Aes extends Base {
                    Cipher create() throws Exception { return Cipher.getInstance("AES"); }
                }
                static void encrypt(Key k) throws Exception { new Aes().run(k); }
                """));
    }

    /** A cipher created by a factory the caller is given. */
    @Test
    void objectFromAnInterface() throws Exception {
        assertEquals(List.of("AES [encrypt] in create"), functions("""
                interface Factory { Cipher create() throws Exception; }
                static class Aes implements Factory {
                    public Cipher create() throws Exception { return Cipher.getInstance("AES"); }
                }
                static void run(Factory f, Key k) throws Exception {
                    Cipher c = f.create();
                    c.init(Cipher.ENCRYPT_MODE, k);
                }
                static void encrypt(Key k) throws Exception { run(new Aes(), k); }
                """));
    }

    /** A cipher a constructor creates and another method uses. */
    @Test
    @Disabled("P23 in docs/roadmap.md: what is done with an object kept in a field isn't followed")
    void objectKeptInAField() throws Exception {
        assertEquals(List.of("AES [encrypt] in <init>"), functions("""
                static class Enc {
                    final Cipher c;
                    Enc() throws Exception { c = Cipher.getInstance("AES"); }
                    void run(Key k) throws Exception { c.init(Cipher.ENCRYPT_MODE, k); }
                }
                static void encrypt(Key k) throws Exception { new Enc().run(k); }
                """));
    }

    /** A cipher given by the getter of an object holding it. */
    @Test
    @Disabled("P23 in docs/roadmap.md: what is done with an object kept in a field isn't followed")
    void objectFromAGetter() throws Exception {
        assertEquals(List.of("AES [encrypt] in encrypt"), functions("""
                static class Box {
                    final Cipher c;
                    Box(Cipher c) { this.c = c; }
                    Cipher get() { return c; }
                }
                static void encrypt(Key k) throws Exception {
                    Box b = new Box(Cipher.getInstance("AES"));
                    b.get().init(Cipher.ENCRYPT_MODE, k);
                }
                """));
    }

    private void assertAssets(List<String> expected, String members) throws IOException {
        assertEquals(expected, assets(scan(members)));
    }

    /** The algorithms of a class, each as {@code <name> [<functions>] in <method>}. */
    private List<String> functions(String members) throws IOException {
        final List<String> result = new ArrayList<>();
        for (Component c : scan(members).getComponents()) {
            final var algorithm = c.getCryptoProperties().getAlgorithmProperties();
            for (Occurrence o : algorithm == null ? List.<Occurrence> of() : c.getEvidence().getOccurrences()) {
                final String symbol = o.getSymbol().substring(0, o.getSymbol().indexOf('('));
                result.add(c.getName() + " " + (algorithm.getCryptoFunctions() == null ? List.of()
                        : algorithm.getCryptoFunctions().stream().map(f -> f.getName()).toList()) + " in "
                        + symbol.substring(symbol.lastIndexOf('#') + 1));
            }
        }
        result.sort(null);
        return result;
    }

    private Bom scan(String members) throws IOException {
        final Path lib = TestJars.compile(tmp, "lib", Map.of("org/lib/Names.java", LIBRARY), null);
        final Path app = TestJars.compile(tmp, "app", Map.of("org/app/App.java", """
                package org.app;
                import java.security.*;
                import java.util.ArrayList;
                import java.util.HashMap;
                import java.util.List;
                import java.util.Map;
                import java.util.function.Consumer;
                import java.util.function.Supplier;
                import javax.crypto.*;
                import org.lib.Names;
                public class App {
                %s
                }
                """.formatted(members)), lib);
        final ArtifactCoordinates artifact = coords("org.app/app/1.0");
        try (JarCache jars = new JarCache()) {
            return bom(Scans.read(jars, Map.of(artifact, app, coords("org.lib/lib/1.0"), lib),
                    (a, m) -> !m.contains(".unused(")).scan(artifact));
        }
    }

    private static List<String> assets(Bom bom) {
        final List<String> result = new ArrayList<>();
        for (Component c : bom.getComponents()) {
            for (Occurrence o : c.getEvidence().getOccurrences()) {
                final String symbol = o.getSymbol().substring(0, o.getSymbol().indexOf('('));
                result.add(c.getName() + " in "
                        + symbol.substring(symbol.lastIndexOf('#') + 1)
                        + (isOpen(c, o) ? ", open" : ""));
            }
        }
        result.sort(null);
        return result;
    }

    private static boolean isOpen(Component c, Occurrence o) {
        if (c.getProperties() != null) {
            for (Property p : c.getProperties()) {
                if ((p.getName().equals("cryptid:unresolved") || p.getName().equals("cryptid:open-values"))
                        && p.getValue().split(" ")[0].equals(o.getBomRef())) {
                    return true;
                }
            }
        }
        return false;
    }
}
