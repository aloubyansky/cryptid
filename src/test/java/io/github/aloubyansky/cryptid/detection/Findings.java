package io.github.aloubyansky.cryptid.detection;

import java.util.List;
import java.util.Set;

import io.github.aloubyansky.cryptid.bytecode.CallResolver;
import io.github.aloubyansky.cryptid.bytecode.CallSite;
import io.github.aloubyansky.cryptid.bytecode.Gaps;
import io.github.aloubyansky.cryptid.bytecode.Hit;
import io.github.aloubyansky.cryptid.bytecode.MethodSource;
import io.github.aloubyansky.cryptid.bytecode.Selected;

/** All findings of a detector over methods interpreted already, for which each question has its answer at once. */
public final class Findings {

    /** Answers at once, whatever is asked. */
    private static final CallResolver AT_ONCE = new CallResolver() {
        @Override
        public List<Hit> resolve(String method, long params, String on, Gaps gaps) {
            throw new UnsupportedOperationException();
        }

        @Override
        public Selected select(String method, long selectors, Set<Object> consts, boolean open, CallSite call, int arg,
                String artifact) {
            throw new UnsupportedOperationException();
        }
    };

    private Findings() {
    }

    public static List<Finding> of(CryptoDetector detector, MethodSource methods) {
        final CryptoDetector.Detection detection = detector.detect(methods);
        if (!detection.proceed(AT_ONCE)) {
            throw new AssertionError("Not answered at once");
        }
        return detection.findings();
    }
}
