import java.io.InputStream;
import java.nio.file.*;
import java.util.*;
import java.util.jar.*;
import org.objectweb.asm.*;
import org.objectweb.asm.tree.*;

/**
 * Virtual calls passing a crypto engine object ({@code Cipher}, {@code Signature},
 * {@code MessageDigest} and the other JCA engines) to a method that analyzed subclasses override
 * with calls on that parameter: the calls the object graph doesn't follow, as a call runs the
 * method it names, not its overrides. The measurement behind the detection backlog's
 * <i>Overriding dispatch in the object graph</i> in docs/roadmap.md (2026-12-13).
 *
 * <p>Prints one line per call site and argument: the calling method, the method called, the
 * argument and its type, what the method called does with it ({@code abstract}, {@code uses},
 * {@code ignores}), and the overrides using it. Totals go to standard error.
 *
 * <p>Approximate: an override uses the parameter if it loads it and later calls a method of the
 * engine's type; receivers and other crypto objects (keys, specs) aren't counted.
 *
 * <p>Usage: {@code java -cp <asm>:<asm-tree> Overrides.java <jars.txt>}, with a list from
 * list-jars.py.
 */
public class Overrides {
    static final Map<String, ClassNode> nodes = new HashMap<>();
    static final Map<String, List<String>> children = new HashMap<>();
    static final Set<String> ENGINES = Set.of("javax/crypto/Cipher", "javax/crypto/Mac", "javax/crypto/KeyAgreement", "javax/crypto/KeyGenerator",
            "javax/crypto/SecretKeyFactory", "java/security/Signature", "java/security/MessageDigest", "java/security/KeyPairGenerator",
            "java/security/KeyFactory", "java/security/AlgorithmParameters", "java/security/SecureRandom", "java/security/KeyStore");

    public static void main(String[] a) throws Exception {
        for (String j : Files.readAllLines(Path.of(a[0]))) {
            try (JarFile jf = new JarFile(j)) {
                for (Enumeration<JarEntry> en = jf.entries(); en.hasMoreElements();) {
                    JarEntry e = en.nextElement();
                    if (!e.getName().endsWith(".class") || e.getName().startsWith("META-INF/")) continue;
                    try (InputStream in = jf.getInputStream(e)) {
                        ClassNode cn = new ClassNode();
                        new ClassReader(in).accept(cn, ClassReader.SKIP_FRAMES);
                        if (nodes.putIfAbsent(cn.name, cn) != null) continue;
                        if (cn.superName != null) children.computeIfAbsent(cn.superName, k -> new ArrayList<>()).add(cn.name);
                        for (String i : cn.interfaces) children.computeIfAbsent(i, k -> new ArrayList<>()).add(cn.name);
                    } catch (Exception ex) { }
                }
            }
        }
        int sites = 0;
        Set<String> methodsWithOverrides = new TreeSet<>();
        Map<String, Integer> declaredKinds = new TreeMap<>();
        for (ClassNode cn : nodes.values()) {
            for (MethodNode m : cn.methods) {
                for (AbstractInsnNode i : m.instructions) {
                    if (!(i instanceof MethodInsnNode mi) || mi.getOpcode() == Opcodes.INVOKESTATIC || mi.getOpcode() == Opcodes.INVOKESPECIAL) continue;
                    if (!nodes.containsKey(mi.owner)) continue;
                    Type[] args = Type.getArgumentTypes(mi.desc);
                    for (int p = 0; p < args.length; p++) {
                        if (args[p].getSort() != Type.OBJECT || !ENGINES.contains(args[p].getInternalName())) continue;
                        // overrides below the owner, other than the method the call resolves to statically
                        List<String> using = new ArrayList<>();
                        for (String sub : subclasses(mi.owner)) {
                            ClassNode sc = nodes.get(sub);
                            for (MethodNode om : sc.methods) {
                                if (om.name.equals(mi.name) && om.desc.equals(mi.desc) && (om.access & Opcodes.ACC_ABSTRACT) == 0 && usesParam(om, p, args[p].getInternalName())) {
                                    using.add(sub);
                                }
                            }
                        }
                        if (using.isEmpty()) continue;
                        String declared = declaredKind(mi.owner, mi.name, mi.desc, p, args[p].getInternalName());
                        declaredKinds.merge(declared, 1, Integer::sum);
                        sites++;
                        methodsWithOverrides.add(mi.owner + "." + mi.name + mi.desc);
                        System.out.println(cn.name + "." + m.name + "\t" + mi.owner + "." + mi.name + "\targ" + p + " " + args[p].getInternalName() + "\tdeclared:" + declared + "\toverrides using it:" + using.size() + " " + using.subList(0, Math.min(3, using.size())));
                    }
                }
            }
        }
        System.err.println("sites " + sites + ", methods " + methodsWithOverrides.size() + ", declared " + declaredKinds);
    }

    static List<String> subclasses(String owner) {
        List<String> out = new ArrayList<>();
        Deque<String> q = new ArrayDeque<>(children.getOrDefault(owner, List.of()));
        Set<String> seen = new HashSet<>();
        while (!q.isEmpty()) {
            String c = q.pop();
            if (!seen.add(c) || !nodes.containsKey(c)) continue;
            out.add(c);
            q.addAll(children.getOrDefault(c, List.of()));
        }
        return out;
    }

    /** Whether the method calls a method of the engine type on parameter p (approximated: any call on that type after loading p). */
    static boolean usesParam(MethodNode m, int p, String type) {
        int slot = (m.access & Opcodes.ACC_STATIC) != 0 ? 0 : 1;
        Type[] args = Type.getArgumentTypes(m.desc);
        for (int k = 0; k < p; k++) slot += args[k].getSize();
        boolean loaded = false;
        for (AbstractInsnNode i : m.instructions) {
            if (i instanceof VarInsnNode v && v.getOpcode() == Opcodes.ALOAD && v.var == slot) loaded = true;
            if (loaded && i instanceof MethodInsnNode mi && mi.owner.equals(type)) return true;
        }
        return false;
    }

    /** What the method the call names does with the parameter: abstract (all calls in overrides), uses it, or doesn't. */
    static String declaredKind(String owner, String name, String desc, int p, String type) {
        for (String c = owner; c != null && nodes.containsKey(c); c = nodes.get(c).superName) {
            for (MethodNode m : nodes.get(c).methods) {
                if (m.name.equals(name) && m.desc.equals(desc)) {
                    if ((m.access & Opcodes.ACC_ABSTRACT) != 0) return "abstract";
                    return usesParam(m, p, type) ? "uses" : "ignores";
                }
            }
        }
        return "interface";
    }
}
