import java.io.InputStream;
import java.nio.file.*;
import java.util.*;
import java.util.jar.*;
import org.objectweb.asm.*;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.tree.analysis.*;

/**
 * Static fields of another JAR of the run whose value flows, within a method, into an argument or
 * the receiver of a call to a crypto API ({@code javax/crypto}, {@code java/security}, Bouncy
 * Castle): the measurement behind value model task 7 in docs/roadmap.md (2026-12-13).
 *
 * <p>Prints one line per call site, argument and field: the calling method and line, the API
 * called, the argument, what the field holds (a {@code constantvalue} javac inlines, an
 * {@code enum} constant, {@code final-set-in-code}, {@code mutable}, or {@code inherited}), and
 * the field, {@code (through)} where the value reaches the argument through a computation or a
 * call. Totals by kind go to standard error.
 *
 * <p>Approximate: one method at a time (ASM's {@code SourceInterpreter}), any crypto API rather
 * than the specified ones, flows followed through loads, casts, field reads, calls and
 * {@code invokedynamic} up to a depth of 12. A class in several JARs counts as the first's.
 *
 * <p>Usage: {@code java -cp <asm>:<asm-tree>:<asm-analysis> CrossStatic.java <jars.txt>}, with a
 * list from list-jars.py.
 */
public class CrossStatic {
    static final Map<String, ClassNode> nodes = new HashMap<>();
    static final Map<String, String> jarOf = new HashMap<>();

    public static void main(String[] a) throws Exception {
        for (String j : Files.readAllLines(Path.of(a[0]))) {
            try (JarFile jf = new JarFile(j)) {
                for (Enumeration<JarEntry> en = jf.entries(); en.hasMoreElements();) {
                    JarEntry e = en.nextElement();
                    if (!e.getName().endsWith(".class") || e.getName().startsWith("META-INF/")) continue;
                    try (InputStream in = jf.getInputStream(e)) {
                        ClassNode cn = new ClassNode();
                        new ClassReader(in).accept(cn, ClassReader.SKIP_FRAMES);
                        if (nodes.putIfAbsent(cn.name, cn) == null) jarOf.put(cn.name, j);
                    } catch (Exception ex) { }
                }
            }
        }
        Map<String, Integer> kinds = new TreeMap<>();
        Set<String> sites = new TreeSet<>();
        for (ClassNode cn : nodes.values()) {
            for (MethodNode m : cn.methods) {
                if (m.instructions.size() == 0) continue;
                boolean hasCrypto = false, hasCross = false;
                for (AbstractInsnNode i : m.instructions) {
                    if (i instanceof MethodInsnNode mi && crypto(mi.owner)) hasCrypto = true;
                    if (i instanceof FieldInsnNode f && f.getOpcode() == Opcodes.GETSTATIC && cross(cn.name, f.owner)) hasCross = true;
                }
                if (!hasCrypto || !hasCross) continue;
                Frame<SourceValue>[] frames;
                try { frames = new Analyzer<>(new SourceInterpreter()).analyze(cn.name, m); } catch (Exception ex) { continue; }
                AbstractInsnNode[] insns = m.instructions.toArray();
                Map<AbstractInsnNode, Integer> idx = new HashMap<>();
                for (int k = 0; k < insns.length; k++) idx.put(insns[k], k);
                for (int k = 0; k < insns.length; k++) {
                    if (!(insns[k] instanceof MethodInsnNode mi) || !crypto(mi.owner) || frames[k] == null) continue;
                    Frame<SourceValue> f = frames[k];
                    int nargs = Type.getArgumentTypes(mi.desc).length + (mi.getOpcode() == Opcodes.INVOKESTATIC ? 0 : 1);
                    for (int p = 0; p < nargs; p++) {
                        SourceValue v = f.getStack(f.getStackSize() - nargs + p);
                        Set<String> found = new TreeSet<>();
                        trace(cn.name, v, frames, idx, found, new HashSet<>(), 0);
                        for (String s : found) {
                            String line = cn.name + "." + m.name + ":" + line(insns, k) + "\t" + mi.owner + "." + mi.name + "\targ" + p + "\t" + s;
                            if (sites.add(line)) kinds.merge(s.split("\t")[0], 1, Integer::sum);
                        }
                    }
                }
            }
        }
        sites.forEach(System.out::println);
        System.err.println(kinds);
    }

    static boolean crypto(String owner) {
        return owner.startsWith("javax/crypto/") || owner.startsWith("java/security/") || owner.startsWith("org/bouncycastle/") && !owner.startsWith("org/bouncycastle/util/");
    }

    /** A class of another JAR of the run: analyzed, but not with the reading class. */
    static boolean cross(String reader, String owner) {
        String j = jarOf.get(owner);
        return j != null && !j.equals(jarOf.get(reader));
    }

    static void trace(String cls, SourceValue v, Frame<SourceValue>[] frames, Map<AbstractInsnNode, Integer> idx, Set<String> found, Set<AbstractInsnNode> seen, int depth) {
        if (depth > 12) return;
        for (AbstractInsnNode i : v.insns) {
            if (!seen.add(i)) continue;
            if (i instanceof FieldInsnNode f && f.getOpcode() == Opcodes.GETSTATIC) {
                if (cross(cls, f.owner)) found.add(kind(f) + "\t" + f.owner + "." + f.name + " " + f.desc + (depth == 0 ? "" : " (through)"));
                continue;
            }
            Integer k = idx.get(i);
            if (k == null || frames[k] == null) continue;
            Frame<SourceValue> fr = frames[k];
            int n = 0;
            if (i instanceof VarInsnNode vi && vi.getOpcode() >= Opcodes.ILOAD && vi.getOpcode() <= Opcodes.ALOAD) {
                trace(cls, fr.getLocal(vi.var), frames, idx, found, seen, depth + 1);
                continue;
            }
            if (i instanceof VarInsnNode) n = 1;
            else if (i instanceof MethodInsnNode mi) n = Type.getArgumentTypes(mi.desc).length + (mi.getOpcode() == Opcodes.INVOKESTATIC ? 0 : 1);
            else if (i instanceof InvokeDynamicInsnNode id) n = Type.getArgumentTypes(id.desc).length;
            else if (i instanceof FieldInsnNode f && f.getOpcode() == Opcodes.GETFIELD) n = 1;
            else if (i.getOpcode() == Opcodes.CHECKCAST || i.getOpcode() == Opcodes.DUP) n = 1;
            else if (i.getOpcode() == Opcodes.AALOAD) n = 2;
            for (int p = 0; p < n && p < fr.getStackSize(); p++) {
                trace(cls, fr.getStack(fr.getStackSize() - n + p), frames, idx, found, seen, depth + 1);
            }
        }
    }

    /** What the field holds: a compile-time constant (inlined by javac, so never read), an enum constant, or set in code. */
    static String kind(FieldInsnNode f) {
        ClassNode cn = nodes.get(f.owner);
        for (FieldNode fn : cn.fields) {
            if (fn.name.equals(f.name)) {
                if (fn.value != null) return "constantvalue";
                if ((fn.access & Opcodes.ACC_ENUM) != 0) return "enum";
                return (fn.access & Opcodes.ACC_FINAL) != 0 ? "final-set-in-code" : "mutable";
            }
        }
        return "inherited";
    }

    static int line(AbstractInsnNode[] insns, int k) {
        for (int j = k; j >= 0; j--) if (insns[j] instanceof LineNumberNode ln) return ln.line;
        return 0;
    }
}
