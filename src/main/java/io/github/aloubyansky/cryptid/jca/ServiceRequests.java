package io.github.aloubyansky.cryptid.jca;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Predicate;

import io.github.aloubyansky.cryptid.bytecode.AVal;
import io.github.aloubyansky.cryptid.bytecode.Analyzer;
import io.github.aloubyansky.cryptid.bytecode.CallSite;
import io.github.aloubyansky.cryptid.bytecode.MethodResult;
import io.github.aloubyansky.cryptid.program.CalledMethod;
import io.github.aloubyansky.cryptid.program.JarModels;

/**
 * Reads which services a JAR's methods create by asking a provider for them, {@code
 * provider.getService(type, algorithm).newInstance(...)}, as libraries with service types of their
 * own do, e.g. Elytron's {@code PasswordFactory}. The JCA's own {@code getInstance} calls are
 * detected uses instead, see {@link JcaUse}.
 */
final class ServiceRequests {

    /**
     * A service a method asks a provider for and creates.
     *
     * @param method the method, {@code owner.name+descriptor}
     * @param type the service's type
     * @param algorithms the algorithms it may ask for; empty if they aren't all known
     */
    record Request(String method, String type, Set<String> algorithms) {
    }

    private ServiceRequests() {
    }

    /**
     * Reads the requests, interpreting only the methods making them and what their values depend on.
     *
     * @param jar the JAR's classes
     * @param isProvider whether a class, by internal name, is {@code java.security.Provider} or a
     *        subclass
     * @return the requests whose type is known from the method making them
     */
    static List<Request> read(JarModels jar, Predicate<String> isProvider) {
        final Map<Boolean, Set<String>> calling = jar.methodsCalling(Map.of(
                Boolean.TRUE, cs -> isGetService(cs, isProvider),
                Boolean.FALSE, ServiceRequests::isNewInstance));
        final Set<String> methods = new TreeSet<>(calling.getOrDefault(Boolean.TRUE, Set.of()));
        methods.retainAll(calling.getOrDefault(Boolean.FALSE, Set.of()));
        if (methods.isEmpty()) {
            return List.of();
        }
        final List<Request> result = new ArrayList<>();
        final Analyzer analyzer = new Analyzer(jar);
        for (MethodResult m : analyzer.analyze(analyzer.closure(methods))) {
            if (methods.contains(m.method())) {
                requests(m, isProvider, result);
            }
        }
        return result;
    }

    private static void requests(MethodResult m, Predicate<String> isProvider, List<Request> result) {
        // the calls asking, by the service each gives
        final Map<Integer, CallSite> asking = new LinkedHashMap<>();
        for (CallSite cs : m.calls()) {
            if (isGetService(cs, isProvider)) {
                asking.put(cs.created(), cs);
            }
        }
        for (Map.Entry<Integer, CallSite> e : asking.entrySet()) {
            if (m.calls().stream().noneMatch(cs -> isNewInstance(cs) && cs.receiver().createdAt(e.getKey()))) {
                continue;
            }
            final Set<String> algorithms = known(e.getValue().args()[1]);
            for (Object type : e.getValue().args()[0].consts()) {
                if (type instanceof String t) {
                    result.add(new Request(m.method(), t, algorithms));
                }
            }
        }
    }

    /** The strings a value may be, if it's only those, else none. */
    private static Set<String> known(AVal value) {
        final Set<Object> consts = value.exactConsts();
        if (consts == null) {
            return Set.of();
        }
        final Set<String> result = new TreeSet<>();
        for (Object c : consts) {
            if (!(c instanceof String s)) {
                return Set.of();
            }
            result.add(s);
        }
        return result;
    }

    private static boolean isGetService(CalledMethod cs, Predicate<String> isProvider) {
        return cs.name().equals("getService")
                && cs.descriptor().equals("(Ljava/lang/String;Ljava/lang/String;)Ljava/security/Provider$Service;")
                && isProvider.test(cs.owner());
    }

    private static boolean isNewInstance(CalledMethod cs) {
        return cs.name().equals("newInstance") && cs.owner().equals("java/security/Provider$Service");
    }
}
