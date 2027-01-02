package io.github.aloubyansky.cryptid.detection;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import io.github.aloubyansky.cryptid.bytecode.Call;
import io.github.aloubyansky.cryptid.bytecode.CallResolver;
import io.github.aloubyansky.cryptid.bytecode.CallSite;
import io.github.aloubyansky.cryptid.bytecode.Gaps;
import io.github.aloubyansky.cryptid.bytecode.Hit;
import io.github.aloubyansky.cryptid.bytecode.MethodResult;
import io.github.aloubyansky.cryptid.bytecode.Selected;
import io.github.aloubyansky.cryptid.bytecode.Target;
import io.github.aloubyansky.cryptid.program.Types;
import io.github.aloubyansky.cryptid.spec.CryptoApiMatcher;

/** What detection finds in methods interpreted already, for which each question has its answer at once. */
public final class Findings {

    /** Gives no callers but those among some methods, for following objects only. */
    static class Only implements CallResolver {
        private final List<MethodResult> methods;
        private final Types types;

        Only(List<MethodResult> methods, Types types) {
            this.methods = methods;
            this.types = types;
        }

        @Override
        public List<Call> callsReaching(String method) {
            final List<Call> result = new ArrayList<>();
            final String member = method.substring(method.indexOf('.') + 1);
            for (MethodResult m : methods) {
                for (CallSite c : m.calls()) {
                    if (member.equals(c.name() + c.descriptor()) && method.equals(runs(c))) {
                        result.add(new Call(m, c, null, ""));
                    }
                }
            }
            return result;
        }

        @Override
        public List<Target> targets(Call call) {
            final String runs = runs(call.call());
            return methods.stream().filter(m -> m.method().equals(runs))
                    .map(m -> new Target(m, call.artifact(), call.prefix())).toList();
        }

        private String runs(CallSite c) {
            final String runs = c.runs(types);
            final String member = c.name() + c.descriptor();
            final String declared = runs != null || c.name().equals("<init>") ? runs : types.declared(c.owner(), member);
            return declared == null ? c.owner() + "." + member : declared;
        }

        @Override
        public MethodResult method(String artifact, String method) {
            return null;
        }

        @Override
        public List<Hit> resolve(String method, long params, String on, Gaps gaps) {
            throw new UnsupportedOperationException();
        }

        @Override
        public Selected select(String method, long selectors, Set<Object> consts, boolean open, CallSite call, int arg) {
            throw new UnsupportedOperationException();
        }
    }

    private Findings() {
    }

    /** All findings of a detector in methods, whose objects are followed between these only. */
    public static List<Finding> of(CryptoDetector detector, List<MethodResult> methods, Types types) {
        return of(detector, methods, new Only(methods, types));
    }

    static List<Finding> of(CryptoDetector detector, List<MethodResult> methods, CallResolver program) {
        final CryptoDetector.Detection detection = detector.detect(methods, program);
        if (!detection.proceed(program)) {
            throw new AssertionError("Not answered at once");
        }
        return detection.findings();
    }

    /** The calls of methods, whose objects are followed between these only. */
    static CryptoCallIndex index(List<MethodResult> methods, CryptoApiMatcher matcher, Types types) {
        return new CryptoCallIndex(methods, new Only(methods, types), types, null, matcher);
    }
}
