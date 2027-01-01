package io.github.aloubyansky.cryptid.program;

import java.util.Arrays;
import java.util.BitSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.IntPredicate;

import io.smallrye.classfile.ClassModel;
import io.smallrye.classfile.CodeElement;
import io.smallrye.classfile.FieldModel;
import io.smallrye.classfile.Instruction;
import io.smallrye.classfile.MethodModel;
import io.smallrye.classfile.Opcode;
import io.smallrye.classfile.constantpool.ClassEntry;
import io.smallrye.classfile.constantpool.MemberRefEntry;
import io.smallrye.classfile.extras.reflect.AccessFlag;
import io.smallrye.classfile.instruction.BranchInstruction;
import io.smallrye.classfile.instruction.FieldInstruction;
import io.smallrye.classfile.instruction.InvokeDynamicInstruction;
import io.smallrye.classfile.instruction.InvokeInstruction;

/**
 * What the classes of a JAR, or of all JARs of a program ({@link #of(List)}), declare, and what
 * their methods read, store and call, recorded in one walk over their code: what decides which methods to interpret, and what a
 * call among them may
 * run, without the class files, of which only those with a method interpreted are read again.
 *
 * <p>
 * Kept as numbers ({@link Names}): a program has hundreds of thousands of methods, of which a few
 * percent are interpreted. A class or method of the JAR has a position too, in class then method
 * order. Immutable, so whoever needs a JAR's facts shares them.
 */
final class JarIndex {

    /** Only a single implementation can run: static, private, final, or of a final class. */
    static final int EXACT = 1;
    /** Not {@link #EXACT}, and returns a {@code String}, an {@code int} or its own class, as a builder's setter does. */
    static final int DISPATCHABLE = 2;
    /** Reads no field and invokes nothing. */
    static final int LEAF = 4;
    static final int ABSTRACT = 8;

    private static final int[] NONE = {};

    /**
     * Lists of numbers, one for each position.
     *
     * @param start where each list starts in {@code values}, and where the last ends
     * @param values the lists' numbers, one list after the other
     */
    record Rows(int[] start, int[] values) {
    }

    /**
     * Lists of names' numbers by a name's number.
     *
     * @param keys the names having a list, sorted
     * @param rows their lists
     */
    record Groups(int[] keys, Rows rows) {

        /** Gives the names listed for a name, none if it has no list. */
        int[] of(int key) {
            final int i = key < 0 ? -1 : Arrays.binarySearch(keys, key);
            return i < 0 ? NONE : Arrays.copyOfRange(rows.values, rows.start[i], rows.start[i + 1]);
        }

        /**
         * The lists by other names, those of names becoming one put together.
         *
         * @param renamed name -> its new name, for those having one
         * @param methodAt the positions of the methods listed: the order of a list, as numbers have
         *        none that's the same in each run
         * @param methods the methods by position
         */
        Groups renamed(Map<Integer, Integer> renamed, Positions methodAt, int[] methods) {
            boolean any = false;
            for (int i = 0; !any && i < keys.length; i++) {
                any = renamed.containsKey(keys[i]);
            }
            if (!any) {
                return this;
            }
            final long[] pairs = new long[rows.values.length];
            for (int i = 0; i < keys.length; i++) {
                final long key = (long) renamed.getOrDefault(keys[i], keys[i]) << 32;
                for (int v = rows.start[i]; v < rows.start[i + 1]; v++) {
                    pairs[v] = key | methodAt.find(rows.values[v]);
                }
            }
            Arrays.sort(pairs);
            final Builder.GroupsBuilder result = new Builder.GroupsBuilder();
            for (int i = 0; i < pairs.length; i++) {
                if (i == 0 || pairs[i] != pairs[i - 1]) {
                    result.add((int) (pairs[i] >> 32), methods[(int) pairs[i]]);
                }
            }
            return result.build();
        }
    }

    /**
     * Positions by a name's number.
     *
     * @param keys the names, sorted
     * @param positions the position of each
     */
    private record Positions(int[] keys, int[] positions) {

        static Positions of(int[] ids) {
            final long[] sorted = new long[ids.length];
            for (int i = 0; i < ids.length; i++) {
                sorted[i] = (long) ids[i] << 32 | i;
            }
            Arrays.sort(sorted);
            final int[] keys = new int[ids.length];
            final int[] positions = new int[ids.length];
            for (int i = 0; i < ids.length; i++) {
                keys[i] = (int) (sorted[i] >> 32);
                positions[i] = (int) sorted[i];
            }
            return new Positions(keys, positions);
        }

        int find(int id) {
            final int i = id < 0 ? -1 : Arrays.binarySearch(keys, id);
            return i < 0 ? -1 : positions[i];
        }
    }

    private final Names names;

    private final int[] classes;
    private final int[] classFlags;
    /** Each class's superclass, -1 for none. */
    private final int[] superclasses;
    private final Rows interfaces;
    /** Where each class's methods start in {@link #methods}, and where the last's end. */
    private final int[] methodsStart;
    private final Positions classAt;
    /**
     * JAR entries, without {@code .class}, of the classes not at the path of their name, e.g. under {@code BOOT-INF/classes}.
     */
    private final Map<Integer, String> entries;

    private final int[] methods;
    private final byte[] methodFlags;
    private final Positions methodAt;
    private final Rows fieldsRead;
    private final Rows called;
    /** Per method, the methods it calls or makes references to, each shifted left by one, the low bit set if static. */
    private final Rows referenced;

    private final Groups fieldWriters;
    private final Groups arrayFieldReaders;
    private final Groups mapPutters;
    private final Groups delegating;
    /** The lambdas its code makes of interfaces that aren't the JDK's, each class once. */
    private final List<LambdaClass> lambdas;
    private final int[] enumConstantFields;
    private final int[] privateArrayFields;
    /** The fields its classes declare. */
    private final int[] declaredFields;
    /** Field as its code names it -> as the class declaring it does, where that's another; see {@link Fields}. */
    private final Map<Integer, Integer> declaredAs;
    /** Which of the indexes this is made of each class is from, or {@code null} for one JAR's. */
    private final int[] parts;

    private JarIndex(Builder b) {
        names = b.names;
        classes = b.classes.toArray();
        classFlags = b.classFlags.toArray();
        superclasses = b.superclasses.toArray();
        interfaces = b.interfaces.build();
        methodsStart = b.methodsStart.toArray();
        classAt = Positions.of(classes);
        entries = Map.copyOf(b.entries);
        methods = b.methods.toArray();
        methodFlags = new byte[methods.length];
        for (int i = 0; i < methods.length; i++) {
            methodFlags[i] = (byte) b.methodFlags.get(i);
        }
        methodAt = Positions.of(methods);
        fieldsRead = b.fieldsRead.build();
        called = b.called.build();
        referenced = b.referenced.build();
        fieldWriters = b.fieldWriters.build();
        arrayFieldReaders = b.arrayFieldReaders.build();
        mapPutters = b.mapPutters.build();
        delegating = b.delegating.build();
        lambdas = List.copyOf(b.lambdas);
        enumConstantFields = sorted(b.enumConstantFields);
        privateArrayFields = sorted(b.privateArrayFields);
        declaredFields = sorted(b.declaredFields);
        declaredAs = Map.copyOf(b.declaredAs);
        parts = b.parts.size() == 0 ? null : b.parts.toArray();
    }

    /**
     * One index of the classes of several, of a class in more than one the first's.
     *
     * @param indexes the indexes, of the same names, their fields named by the classes declaring them
     */
    static JarIndex of(List<JarIndex> indexes) {
        final Builder all = new Builder(indexes.get(0).names);
        for (int i = 0; i < indexes.size(); i++) {
            all.add(indexes.get(i), i);
        }
        return all.build();
    }

    /** The index with its fields renamed. */
    private JarIndex(JarIndex ix, Map<Integer, Integer> declaredAs) {
        names = ix.names;
        classes = ix.classes;
        classFlags = ix.classFlags;
        superclasses = ix.superclasses;
        interfaces = ix.interfaces;
        methodsStart = ix.methodsStart;
        classAt = ix.classAt;
        entries = ix.entries;
        methods = ix.methods;
        methodFlags = ix.methodFlags;
        methodAt = ix.methodAt;
        final int[] read = ix.fieldsRead.values.clone();
        for (int i = 0; i < read.length; i++) {
            read[i] = declaredAs.getOrDefault(read[i], read[i]);
        }
        fieldsRead = new Rows(ix.fieldsRead.start, read);
        called = ix.called;
        referenced = ix.referenced;
        fieldWriters = ix.fieldWriters.renamed(declaredAs, methodAt, methods);
        arrayFieldReaders = ix.arrayFieldReaders.renamed(declaredAs, methodAt, methods);
        mapPutters = ix.mapPutters.renamed(declaredAs, methodAt, methods);
        delegating = ix.delegating;
        lambdas = ix.lambdas;
        enumConstantFields = ix.enumConstantFields;
        privateArrayFields = ix.privateArrayFields;
        declaredFields = ix.declaredFields;
        this.declaredAs = declaredAs;
        parts = ix.parts;
    }

    /**
     * The index with each field its code reads or stores into named by the class declaring it.
     * Known only once all classes it may inherit from are read.
     *
     * @param declared whether a field, by number, is declared by the class it names
     * @param fields finds the class declaring a field
     */
    JarIndex withFieldsDeclared(IntPredicate declared, Fields fields) {
        final Map<Integer, Integer> renamed = new HashMap<>();
        final Set<Integer> known = new HashSet<>();
        for (int[] named : List.of(fieldsRead.values, fieldWriters.keys)) {
            for (int field : named) {
                if (!declared.test(field) && known.add(field)) {
                    final String name = names.name(field);
                    final String as = fields.declaring(name);
                    if (!as.equals(name)) {
                        renamed.put(field, names.id(as));
                    }
                }
            }
        }
        return renamed.isEmpty() ? this : new JarIndex(this, Map.copyOf(renamed));
    }

    /** As {@link #withFieldsDeclared(IntPredicate, Fields)}, by the JAR's own classes only. */
    JarIndex withOwnFieldsDeclared() {
        return withFieldsDeclared(this::declaresField, new Fields(c -> {
            final int at = classAt(c);
            return at < 0 ? null : new ClassInfo(superclass(at), interfaces(at), Set.of());
        }, f -> declaresField(names.find(f))));
    }

    private boolean declaresField(int field) {
        return Arrays.binarySearch(declaredFields, field) >= 0;
    }

    /** Adds the fields its classes declare, by number. */
    void declaredFields(BitSet to) {
        for (int f : declaredFields) {
            to.set(f);
        }
    }

    /** A field as the class declaring it names it, given as the JAR's code does; -1 stays. */
    int declaredField(int named) {
        return declaredAs.isEmpty() ? named : declaredAs.getOrDefault(named, named);
    }

    private static int[] sorted(IntList list) {
        final int[] result = list.toArray();
        Arrays.sort(result);
        return result;
    }

    Names names() {
        return names;
    }

    // classes, by position

    int classCount() {
        return classes.length;
    }

    /** The position of a class, or -1 if it isn't the JAR's. */
    int classAt(String internalName) {
        return classAt.find(names.find(internalName));
    }

    String className(int c) {
        return names.name(classes[c]);
    }

    /** The JAR entry of a class, without {@code .class}. */
    String entry(int c) {
        final String e = entries.isEmpty() ? null : entries.get(classes[c]);
        return e == null ? className(c) : e;
    }

    /** The position, among the indexes this is made of, of the one a class is from; 0 for one JAR's. */
    int part(int c) {
        return parts == null ? 0 : parts[c];
    }

    boolean isInstantiable(int c) {
        return (classFlags[c] & (AccessFlag.ABSTRACT.mask() | AccessFlag.INTERFACE.mask())) == 0;
    }

    /** A class's superclass, or {@code null} for none. */
    String superclass(int c) {
        return superclasses[c] < 0 ? null : names.name(superclasses[c]);
    }

    List<String> interfaces(int c) {
        return names(interfaces, c);
    }

    int methodsStart(int c) {
        return methodsStart[c];
    }

    int methodsEnd(int c) {
        return methodsStart[c + 1];
    }

    // methods, by position

    int methodCount() {
        return methods.length;
    }

    /** The position of a method, {@code owner.name+descriptor}, or -1 if the JAR doesn't declare it. */
    int methodAt(String method) {
        return methodAt.find(names.find(method));
    }

    int methodAt(int id) {
        return methodAt.find(id);
    }

    String method(int m) {
        return names.name(methods[m]);
    }

    boolean is(int m, int flag) {
        return m >= 0 && (methodFlags[m] & flag) != 0;
    }

    Rows fieldsRead() {
        return fieldsRead;
    }

    Rows called() {
        return called;
    }

    Rows referenced() {
        return referenced;
    }

    // by a field's number, or a method's

    /** The methods storing into a field. */
    int[] fieldWriters(int field) {
        return fieldWriters.of(field);
    }

    /** The methods reading a field holding an array. */
    int[] arrayFieldReaders(int field) {
        return arrayFieldReaders.of(field);
    }

    /** The methods reading a field holding a map, and putting entries into maps. */
    int[] mapPutters(int field) {
        return mapPutters.of(field);
    }

    /** The constructors of a constructor's class and direct subclasses that call it, usually on {@code this}. */
    int[] delegating(int constructor) {
        return delegating.of(constructor);
    }

    boolean isEnumConstantField(int field) {
        return Arrays.binarySearch(enumConstantFields, field) >= 0;
    }

    boolean isPrivateArrayField(int field) {
        return Arrays.binarySearch(privateArrayFields, field) >= 0;
    }

    private List<String> names(Rows rows, int row) {
        final int from = rows.start[row];
        final int to = rows.start[row + 1];
        if (from == to) {
            return List.of();
        }
        final String[] result = new String[to - from];
        for (int i = from; i < to; i++) {
            result[i - from] = names.name(rows.values[i]);
        }
        return List.of(result);
    }

    /** The classes as the class table takes them, by internal name. */
    Map<String, ClassInfo> classInfos() {
        final Map<String, ClassInfo> result = new HashMap<>(classes.length * 4 / 3 + 1);
        for (int c = 0; c < classes.length; c++) {
            final String className = className(c);
            final int member = className.length() + 1;
            final Set<String> all = new HashSet<>((methodsEnd(c) - methodsStart(c)) * 4 / 3 + 1);
            final Set<String> exact = new HashSet<>();
            for (int m = methodsStart(c); m < methodsEnd(c); m++) {
                final String name = method(m).substring(member);
                all.add(name);
                if (is(m, EXACT)) {
                    exact.add(name);
                }
            }
            result.put(className, new ClassInfo(superclass(c), interfaces(c), Set.copyOf(all), Set.copyOf(exact),
                    isInstantiable(c)));
        }
        return result;
    }

    /** The classes of the lambdas its code makes, but for those of the JDK's interfaces. */
    List<LambdaClass> lambdas() {
        return lambdas;
    }

    /** Records classes, one after the other. */
    static final class Builder {

        /** Lists for the positions so far. */
        private static final class RowsBuilder {
            private final IntList start = new IntList();
            private final IntList values = new IntList();

            void add(IntList row) {
                start.add(values.size());
                values.addAll(row);
            }

            /** Adds a list of others. */
            void add(Rows rows, int row) {
                start.add(values.size());
                for (int i = rows.start[row]; i < rows.start[row + 1]; i++) {
                    values.add(rows.values[i]);
                }
            }

            Rows build() {
                final int[] s = Arrays.copyOf(start.toArray(), start.size() + 1);
                s[start.size()] = values.size();
                return new Rows(s, values.toArray());
            }
        }

        /** Pairs of a name and one listed for it, in the order added. */
        private static final class GroupsBuilder {
            private final IntList keys = new IntList();
            private final IntList values = new IntList();

            void add(int key, int value) {
                keys.add(key);
                values.add(value);
            }

            /** Adds the methods listed by others that are taken, given by position. */
            void add(Groups groups, Positions methodAt, BitSet taken) {
                for (int k = 0; k < groups.keys.length; k++) {
                    for (int i = groups.rows.start[k]; i < groups.rows.start[k + 1]; i++) {
                        if (taken.get(methodAt.find(groups.rows.values[i]))) {
                            add(groups.keys[k], groups.rows.values[i]);
                        }
                    }
                }
            }

            Groups build() {
                final int n = keys.size();
                final long[] sorted = new long[n];
                for (int i = 0; i < n; i++) {
                    sorted[i] = (long) keys.get(i) << 32 | i;
                }
                Arrays.sort(sorted);
                final IntList distinct = new IntList();
                final IntList start = new IntList();
                final int[] listed = new int[n];
                for (int i = 0; i < n; i++) {
                    final int key = (int) (sorted[i] >> 32);
                    if (distinct.size() == 0 || distinct.get(distinct.size() - 1) != key) {
                        distinct.add(key);
                        start.add(i);
                    }
                    listed[i] = values.get((int) sorted[i]);
                }
                start.add(n);
                return new Groups(distinct.toArray(), new Rows(start.toArray(), listed));
            }
        }

        private final Names names;
        private final Set<Integer> seen = new HashSet<>();
        private final IntList classes = new IntList();
        private final IntList classFlags = new IntList();
        private final IntList superclasses = new IntList();
        private final RowsBuilder interfaces = new RowsBuilder();
        private final IntList methodsStart = new IntList();
        private final Map<Integer, String> entries = new HashMap<>();
        private final IntList methods = new IntList();
        private final IntList methodFlags = new IntList();
        private final RowsBuilder fieldsRead = new RowsBuilder();
        private final RowsBuilder called = new RowsBuilder();
        private final RowsBuilder referenced = new RowsBuilder();
        private final GroupsBuilder fieldWriters = new GroupsBuilder();
        private final GroupsBuilder arrayFieldReaders = new GroupsBuilder();
        private final GroupsBuilder mapPutters = new GroupsBuilder();
        private final GroupsBuilder delegating = new GroupsBuilder();
        private final Set<LambdaClass> lambdas = new LinkedHashSet<>();
        private final IntList enumConstantFields = new IntList();
        private final IntList privateArrayFields = new IntList();
        private final IntList declaredFields = new IntList();
        // only for an index made of others
        private final Map<Integer, Integer> declaredAs = new HashMap<>();
        private final IntList parts = new IntList();

        // of the class being added: what its constant pool's members are, by index
        /** The member's number plus one, 0 if not met yet. */
        private int[] memberIds = NONE;
        /** Whether the member puts an entry into a map. */
        private boolean[] puts = {};

        // of the method being added, each distinct
        private final IntList read = new IntList();
        private final IntList arraysRead = new IntList();
        private final IntList mapsRead = new IntList();
        private final IntList written = new IntList();
        private final IntList calls = new IntList();
        private final IntList references = new IntList();
        private final IntList delegatedTo = new IntList();
        private final IntList row = new IntList();

        /**
         * @param names the names of the program
         */
        Builder(Names names) {
            this.names = names;
            methodsStart.add(0);
        }

        /** Whether a class was added. */
        boolean hasClass(String internalName) {
            return seen.contains(names.find(internalName));
        }

        /** Adds the classes of an index not added yet, with what's recorded of them. */
        void add(JarIndex ix, int part) {
            final BitSet taken = new BitSet(ix.methods.length);
            for (int c = 0; c < ix.classes.length; c++) {
                final int id = ix.classes[c];
                if (!seen.add(id)) {
                    continue;
                }
                classes.add(id);
                parts.add(part);
                classFlags.add(ix.classFlags[c]);
                superclasses.add(ix.superclasses[c]);
                interfaces.add(ix.interfaces, c);
                final String entry = ix.entries.get(id);
                if (entry != null) {
                    entries.put(id, entry);
                }
                for (int m = ix.methodsStart[c]; m < ix.methodsStart[c + 1]; m++) {
                    taken.set(m);
                    methods.add(ix.methods[m]);
                    methodFlags.add(ix.methodFlags[m]);
                    fieldsRead.add(ix.fieldsRead, m);
                    called.add(ix.called, m);
                    referenced.add(ix.referenced, m);
                }
                methodsStart.add(methods.size());
            }
            fieldWriters.add(ix.fieldWriters, ix.methodAt, taken);
            arrayFieldReaders.add(ix.arrayFieldReaders, ix.methodAt, taken);
            mapPutters.add(ix.mapPutters, ix.methodAt, taken);
            delegating.add(ix.delegating, ix.methodAt, taken);
            lambdas.addAll(ix.lambdas);
            for (int f : ix.enumConstantFields) {
                enumConstantFields.add(f);
            }
            for (int f : ix.privateArrayFields) {
                privateArrayFields.add(f);
            }
            for (int f : ix.declaredFields) {
                declaredFields.add(f);
            }
            ix.declaredAs.forEach(declaredAs::putIfAbsent);
        }

        /**
         * Adds a class, in one walk over its methods' code. Of two of one name, the first counts.
         *
         * @param cm the class
         * @param entry its JAR entry, without {@code .class}, or {@code null}
         * @param facts takes what each method calls and instantiates, for the call graph; {@code
         *        null} if not needed
         * @throws RuntimeException if a method's code can't be read; the builder can't be used then
         */
        void add(ClassModel cm, String entry, List<MethodFacts> facts) {
            final String className = cm.thisClass().asInternalName();
            final int classId = names.id(className);
            if (!seen.add(classId)) {
                return;
            }
            classes.add(classId);
            classFlags.add(cm.flags().flagsMask());
            final String superclass = cm.superclass().map(ClassEntry::asInternalName).orElse(null);
            superclasses.add(superclass == null ? -1 : names.id(superclass));
            row.clear();
            for (ClassEntry i : cm.interfaces()) {
                row.add(names.id(i.asInternalName()));
            }
            interfaces.add(row);
            if (entry != null && !entry.equals(className)) {
                entries.put(classId, entry);
            }
            for (FieldModel fm : cm.fields()) {
                final int field = names.id(className + "." + fm.fieldName().stringValue());
                declaredFields.add(field);
                if (fm.flags().has(AccessFlag.ENUM)) {
                    enumConstantFields.add(field);
                }
                if (fm.flags().has(AccessFlag.PRIVATE) && fm.fieldType().stringValue().startsWith("[")) {
                    privateArrayFields.add(field);
                }
            }
            final int members = cm.constantPool().size();
            memberIds = new int[members];
            puts = new boolean[members];
            final boolean finalClass = cm.flags().has(AccessFlag.FINAL);
            final String ownReturnSuffix = ")L" + className + ";";
            for (MethodModel mm : cm.methods()) {
                add(className, superclass, finalClass, ownReturnSuffix, mm, facts);
            }
            methodsStart.add(methods.size());
        }

        private void add(String className, String superclass, boolean finalClass, String ownReturnSuffix, MethodModel mm,
                List<MethodFacts> facts) {
            final String name = mm.methodName().stringValue();
            final String descriptor = mm.methodType().stringValue();
            final String method = className + "." + name + descriptor;
            final int id = names.id(method);
            read.clear();
            arraysRead.clear();
            mapsRead.clear();
            written.clear();
            calls.clear();
            references.clear();
            delegatedTo.clear();
            final boolean exact = !name.startsWith("<") && (finalClass || mm.flags().has(AccessFlag.STATIC)
                    || mm.flags().has(AccessFlag.PRIVATE) || mm.flags().has(AccessFlag.FINAL));
            int flags = (exact ? EXACT : 0) | (mm.flags().has(AccessFlag.ABSTRACT) ? ABSTRACT : 0);
            final GraphFacts graph = facts == null ? null : new GraphFacts();
            if (mm.code().isPresent()) {
                if (!exact && !name.startsWith("<")
                        && (descriptor.endsWith(")Ljava/lang/String;") || descriptor.endsWith(")I")
                        // and a builder's setters, which may return their receiver
                                || descriptor.endsWith(ownReturnSuffix))) {
                    flags |= DISPATCHABLE;
                }
                boolean putsEntry = false;
                boolean dynamic = false;
                final boolean constructor = name.equals("<init>");
                // the map just read from a field, -1 if none was
                int map = -1;
                for (CodeElement el : mm.code().get()) {
                    if (map >= 0 && el instanceof Instruction) {
                        // one only compared, m == EMPTY_MAP, isn't what the method puts into
                        if (!(el instanceof BranchInstruction b) || b.opcode() == Opcode.GOTO || b.opcode() == Opcode.GOTO_W) {
                            mapsRead.addDistinct(map);
                        }
                        map = -1;
                    }
                    if (graph != null) {
                        graph.accept(el);
                    }
                    if (el instanceof FieldInstruction fi) {
                        final int field = field(fi);
                        map = isMapRead(fi, field) ? field : -1;
                        if (graph != null && (fi.opcode() == Opcode.GETSTATIC || fi.opcode() == Opcode.PUTSTATIC)) {
                            graph.staticField(field);
                        }
                    } else if (el instanceof InvokeInstruction ii) {
                        putsEntry |= call(ii, constructor, className, superclass);
                    } else if (el instanceof InvokeDynamicInstruction dyn) {
                        dynamic = true;
                        final LambdaClass lambda = LambdaClass.of(dyn);
                        if (lambda != null && !Types.isJdkClass(lambda.type())) {
                            lambdas.add(lambda);
                        }
                        final CalledMethod r = JarModels.referencedMethod(dyn, method);
                        if (r != null) {
                            references.addDistinct(
                                    names.id(r.owner() + "." + r.name() + r.descriptor()) << 1 | (r.isStatic() ? 1 : 0));
                        }
                    }
                }
                if (read.size() == 0 && calls.size() == 0 && !dynamic) {
                    flags |= LEAF;
                }
                list(written, fieldWriters, id);
                list(arraysRead, arrayFieldReaders, id);
                list(delegatedTo, delegating, id);
                if (putsEntry) {
                    list(mapsRead, mapPutters, id);
                }
            }
            methods.add(id);
            methodFlags.add(flags);
            fieldsRead.add(read);
            called.add(calls);
            referenced.add(references);
            if (facts != null) {
                facts.add(graph.facts(method));
            }
        }

        private static void list(IntList keys, GroupsBuilder groups, int method) {
            for (int i = 0; i < keys.size(); i++) {
                groups.add(keys.get(i), method);
            }
        }

        /** Records a field read or written; the number of its name. */
        private int field(FieldInstruction fi) {
            final int index = fi.field().index();
            if (memberIds[index] == 0) {
                memberIds[index] = names.id(fi.owner().asInternalName() + "." + fi.name().stringValue()) + 1;
            }
            final int field = memberIds[index] - 1;
            switch (fi.opcode()) {
                case GETSTATIC, GETFIELD -> {
                    read.addDistinct(field);
                    final String type = fi.type().stringValue();
                    if (type.startsWith("[")) {
                        arraysRead.addDistinct(field);
                    }
                }
                default -> written.addDistinct(field);
            }
            return field;
        }

        /** Whether an instruction reads a map entries can be put into. */
        private boolean isMapRead(FieldInstruction fi, int field) {
            if (fi.opcode() != Opcode.GETSTATIC && fi.opcode() != Opcode.GETFIELD) {
                return false;
            }
            final String type = fi.type().stringValue();
            return type.startsWith("L") && JarModels.MAPS.owners().contains(type.substring(1, type.length() - 1))
                    && !JarModels.MAPS.isImmutable(names.name(field));
        }

        /** Records a call; whether it puts an entry into a map. */
        private boolean call(InvokeInstruction ii, boolean constructor, String className, String superclass) {
            final MemberRefEntry ref = ii.method();
            final int index = ref.index();
            if (memberIds[index] == 0) {
                final String owner = ii.owner().asInternalName();
                final String name = ii.name().stringValue();
                final String descriptor = ii.type().stringValue();
                memberIds[index] = names.id(owner + "." + name + descriptor) + 1;
                final MapContracts.Method c = JarModels.MAPS.match(owner, name, descriptor);
                puts[index] = c != null && c.kind() == MapContracts.Kind.put;
            }
            final int callee = memberIds[index] - 1;
            calls.addDistinct(callee);
            references.addDistinct(callee << 1 | (ii.opcode() == Opcode.INVOKESTATIC ? 1 : 0));
            if (constructor && ii.name().equalsString("<init>")) {
                final String owner = ii.owner().asInternalName();
                if (owner.equals(className) || owner.equals(superclass)) {
                    delegatedTo.addDistinct(callee);
                }
            }
            return puts[index];
        }

        /** The index of the classes added so far. */
        JarIndex build() {
            return new JarIndex(this);
        }
    }
}
