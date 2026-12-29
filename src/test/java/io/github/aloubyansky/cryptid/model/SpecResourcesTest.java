package io.github.aloubyansky.cryptid.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import io.github.aloubyansky.cryptid.detection.DetectionSite;
import io.github.aloubyansky.cryptid.reference.RuleSpecExporter;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.ApiSpec;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.Arg;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.Context;
import io.github.aloubyansky.cryptid.spec.CryptoApiSpecs.Role;

/**
 * Checks that everything the specs name can be created at runtime: every value and action
 * factory, every rule-specific action, and every context, including roles, each of which converts
 * back to exactly its spec. Detection only looks these classes up by name, so this also guards
 * the explicit class lists jar tree-shaking relies on.
 */
class SpecResourcesTest {

    private static final DetectionSite LOC = new DetectionSite("X.java", 1, "sig", "m");

    @Test
    void everythingTheSpecsNameCanBeCreated() throws Exception {
        final List<Context> contexts = new ArrayList<>();
        for (ApiSpec spec : CryptoApiSpecs.load().apis()) {
            if ("key-store".equals(spec.material())) {
                // no algorithm: nothing of it is asked of the translators
                continue;
            }
            contexts.add(spec.context());
            if (spec.action() != null) {
                final Object action = ValueFactories.create(spec.action());
                assertNotNull(action != null ? action : ValueFactories.lambdaAction(spec.action(), LOC), spec.api());
            }
            for (Arg arg : spec.args()) {
                if (arg.value() != null) {
                    assertNotNull(ValueFactories.create(arg.value()), spec.api() + " arg " + arg.index());
                }
                roles(arg.roles(), contexts);
            }
            roles(spec.nextRoles(), contexts);
            if (spec.model() != null) {
                assertTrue(OwnModels.names().contains(spec.model()), spec.api() + " names the unknown model " + spec.model());
                assertTrue(spec.action() != null || spec.args().stream().anyMatch(a -> a.value() != null),
                        spec.api() + ": a model node is made of the call's action, or named by an argument's value");
            }
        }
        for (Context c : contexts) {
            assertEquals(c, RuleSpecExporter.context(CryptoContexts.context(c)));
        }
    }

    private static void roles(List<Role> roles, List<Context> contexts) {
        for (Role r : roles) {
            contexts.add(r.context());
            if (r.when() != null) {
                contexts.add(r.when());
            }
        }
    }
}
