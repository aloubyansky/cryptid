package io.github.aloubyansky.cryptid.reach;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.aloubyansky.cryptid.ArtifactCoordinates;
import io.github.aloubyansky.cryptid.EntryPoint;
import io.github.aloubyansky.cryptid.InputArtifact;
import io.github.aloubyansky.cryptid.TestJars;
import io.github.aloubyansky.cryptid.program.Program;
import io.github.aloubyansky.cryptid.spec.EntryPointSpecs;
import io.github.aloubyansky.cryptid.util.Parallel;

class EntryPointDetectorTest {

    /** Stand-ins for the annotations and types the specs name: matching is by name. */
    private static final Map<String, String> API = new LinkedHashMap<>();

    static {
        for (String verb : List.of("GET", "POST", "DELETE")) {
            API.put("jakarta/ws/rs/" + verb + ".java", "package jakarta.ws.rs; import java.lang.annotation.*;"
                    + " @Retention(RetentionPolicy.RUNTIME) public @interface " + verb + " {}");
        }
        API.put("jakarta/ws/rs/Path.java", "package jakarta.ws.rs; import java.lang.annotation.*;"
                + " @Retention(RetentionPolicy.RUNTIME) public @interface Path { String value(); }");
        API.put("jakarta/annotation/security/RolesAllowed.java",
                "package jakarta.annotation.security; import java.lang.annotation.*;"
                        + " @Retention(RetentionPolicy.RUNTIME) public @interface RolesAllowed { String[] value(); }");
        API.put("jakarta/annotation/security/PermitAll.java",
                "package jakarta.annotation.security; import java.lang.annotation.*;"
                        + " @Retention(RetentionPolicy.RUNTIME) public @interface PermitAll {}");
        API.put("jakarta/enterprise/event/Observes.java", "package jakarta.enterprise.event; import java.lang.annotation.*;"
                + " @Retention(RetentionPolicy.RUNTIME) public @interface Observes {}");
        API.put("jakarta/enterprise/context/ApplicationScoped.java",
                "package jakarta.enterprise.context; import java.lang.annotation.*;"
                        + " @Retention(RetentionPolicy.RUNTIME) public @interface ApplicationScoped {}");
        API.put("io/quarkus/runtime/annotations/QuarkusMain.java",
                "package io.quarkus.runtime.annotations; import java.lang.annotation.*;"
                        + " @Retention(RetentionPolicy.RUNTIME) public @interface QuarkusMain {}");
        API.put("jakarta/servlet/http/HttpServlet.java", "package jakarta.servlet.http;"
                + " public abstract class HttpServlet { protected void doGet(Object req, Object resp) {} }");
        API.put("org/kohsuke/stapler/StaplerRequest2.java", "package org.kohsuke.stapler; public interface StaplerRequest2 {}");
        API.put("org/kohsuke/stapler/HttpResponse.java", "package org.kohsuke.stapler; public interface HttpResponse {}");
        API.put("org/kohsuke/stapler/WebMethod.java", "package org.kohsuke.stapler; import java.lang.annotation.*;"
                + " @Retention(RetentionPolicy.RUNTIME) public @interface WebMethod { String[] name(); }");
        API.put("org/kohsuke/stapler/QueryParameter.java", "package org.kohsuke.stapler; import java.lang.annotation.*;"
                + " @Retention(RetentionPolicy.RUNTIME) public @interface QueryParameter {}");
        API.put("jenkins/security/stapler/StaplerNotDispatchable.java",
                "package jenkins.security.stapler; import java.lang.annotation.*;"
                        + " @Retention(RetentionPolicy.RUNTIME) public @interface StaplerNotDispatchable {}");
    }

    private static final ArtifactCoordinates APP = ArtifactCoordinates.jar("org.acme", "app", "1");
    private static final ArtifactCoordinates TOOL = ArtifactCoordinates.jar("org.acme", "tool", "1");
    private static final ArtifactCoordinates LIB = ArtifactCoordinates.jar("org.other", "lib", "1");

    @TempDir
    static Path dir;
    static EntryPointDetector.Result result;

    @BeforeAll
    static void detect() throws Exception {
        final Path api = TestJars.compile(dir, "api", API, null);
        final Map<String, String> app = new LinkedHashMap<>();
        app.put("org/acme/RealmsResource.java", """
                package org.acme;
                import jakarta.ws.rs.*;
                import jakarta.annotation.security.*;
                @Path("/realms")
                @RolesAllowed("admin")
                public class RealmsResource {
                    @GET @Path("{realm}") public String realm(String realm) { return realm; }
                    @POST @PermitAll public void create() {}
                    @Path("{realm}/users") public UsersResource users() { return new UsersResource(); }
                    public void notAnEndpoint() {}
                }
                """);
        app.put("org/acme/UsersResource.java", """
                package org.acme;
                import jakarta.ws.rs.*;
                public class UsersResource {
                    @DELETE @Path("/{id}/") public void delete(String id) {}
                }
                """);
        app.put("org/acme/ApiDefinition.java", """
                package org.acme;
                import jakarta.ws.rs.*;
                @Path("api") public interface ApiDefinition { @GET @Path("status") String status(); }
                """);
        app.put("org/acme/ApiImpl.java", """
                package org.acme;
                public class ApiImpl implements ApiDefinition { public String status() { return "ok"; } }
                """);
        app.put("org/acme/Lifecycle.java", """
                package org.acme;
                import jakarta.enterprise.event.Observes;
                import jakarta.enterprise.context.ApplicationScoped;
                @ApplicationScoped public class Lifecycle { void onStart(@Observes Object event) {} }
                """);
        app.put("org/acme/Servlet.java", """
                package org.acme;
                public class Servlet extends jakarta.servlet.http.HttpServlet {
                    @Override protected void doGet(Object req, Object resp) {}
                }
                """);
        app.put("org/acme/Job.java", """
                package org.acme;
                import org.kohsuke.stapler.*;
                public class Job {
                    public static class Page implements HttpResponse {}
                    public void doBuild(StaplerRequest2 req) {}
                    public Page doPage() { return null; }
                    public void doCheckName(@QueryParameter String name) {}
                    @WebMethod(name = "job.xml") public void xml() {}
                    @jenkins.security.stapler.StaplerNotDispatchable public void doHidden(StaplerRequest2 req) {}
                    public void doNothing() {}
                    public void domain(StaplerRequest2 req) {}
                    void doInternal(StaplerRequest2 req) {}
                    @WebMethod(name = "hidden") void notPublic() {}
                }
                """);
        app.put("org/acme/Main.java", "package org.acme; public class Main { public static void main(String[] args) {} }");
        app.put("org/acme/Other.java", "package org.acme; public class Other { public static void main(String[] args) {} }");
        app.put("org/acme/QMain.java", "package org.acme; @io.quarkus.runtime.annotations.QuarkusMain"
                + " public class QMain { public static void main(String[] args) {} }");
        app.put("org/acme/Provider.java",
                "package org.acme; public class Provider implements Runnable { public void run() {} }");
        final Path appJar = TestJars.compile(dir, "app", app, api, Map.of(
                "META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nMain-Class: org.acme.Main\n",
                "META-INF/services/java.lang.Runnable", "# a comment\norg.acme.Provider\n"));
        // an application artifact without a manifest: every main counts
        final Path toolJar = TestJars.compile(dir, "tool", Map.of("org/acme/tool/Tool.java",
                "package org.acme.tool; public class Tool { public static void main(String[] args) {} }"), null);
        // a library: not searched for entry points, but its beans are instantiated
        final Path libJar = TestJars.compile(dir, "lib", Map.of("org/other/LibResource.java", """
                package org.other;
                import jakarta.ws.rs.*;
                @jakarta.enterprise.context.ApplicationScoped
                @Path("lib") public class LibResource { @GET public String get() { return ""; } }
                """), api);

        final EntryPointSpecs specs = EntryPointSpecs.load();
        final Map<ArtifactCoordinates, Path> jars = new LinkedHashMap<>();
        jars.put(APP, appJar);
        jars.put(TOOL, toolJar);
        jars.put(LIB, libJar);
        jars.put(ArtifactCoordinates.jar("org.acme", "api", "1"), api);
        final List<InputArtifact> inputs = new ArrayList<>();
        jars.forEach((c, jar) -> inputs.add(InputArtifact.builder(c, jar)
                .application(c.groupId().equals("org.acme") && !c.artifactId().equals("api")).build()));
        try (Program program = Program.read(inputs, specs.annotationTypes(), new Parallel(1))) {
            result = new EntryPointDetector(specs, program.classes()).detect(program.artifacts());
        }
    }

    /** A root entry point. */
    private static Optional<EntryPoint> at(String className, String name) {
        return result.entryPoints().stream()
                .filter(e -> e.method().className().equals(className) && e.method().name().equals(name))
                .findFirst();
    }

    /** A callback of a class. */
    private static Optional<EntryPoint> callback(String className, String name) {
        return result.callbacks().getOrDefault(className.replace('.', '/'), List.of()).stream()
                .filter(e -> e.method().name().equals(name))
                .findFirst();
    }

    @Test
    void jaxrsAddressesJoinTheClassAndMethodPaths() {
        final EntryPoint realm = at("org.acme.RealmsResource", "realm").orElseThrow();
        assertEquals(EntryPoint.HTTP, realm.kind());
        assertEquals(EntryPoint.Exposure.EXTERNAL, realm.exposure());
        assertEquals(Optional.of("GET /realms/{realm}"), realm.address());
        assertEquals(EntryPoint.Source.DETECTED, realm.source());
        assertEquals(Optional.of(APP), realm.artifact());
        assertEquals(Optional.of("POST /realms"), at("org.acme.RealmsResource", "create").orElseThrow().address());
        // a sub-resource's methods are callbacks of its class, with a partial address
        assertTrue(at("org.acme.UsersResource", "delete").isEmpty());
        assertEquals(Optional.of("DELETE /{id}"), callback("org.acme.UsersResource", "delete").orElseThrow().address());
        // a locator is a root of its own kind, with a path and no verb; a method without
        // annotations isn't an entry point
        final EntryPoint users = at("org.acme.RealmsResource", "users").orElseThrow();
        assertEquals(EntryPoint.HTTP_LOCATOR, users.kind());
        assertEquals(Optional.of("/realms/{realm}/users"), users.address());
        assertTrue(at("org.acme.RealmsResource", "notAnEndpoint").isEmpty());
    }

    @Test
    void annotationsOnAnInterfaceAreInherited() {
        assertEquals(Optional.of("GET /api/status"), at("org.acme.ApiImpl", "status").orElseThrow().address());
    }

    @Test
    void authenticationFromTheMethodElseTheClass() {
        assertEquals(Optional.of(true), at("org.acme.RealmsResource", "realm").orElseThrow().authenticated());
        assertEquals(Optional.of(false), at("org.acme.RealmsResource", "create").orElseThrow().authenticated());
        assertEquals(Optional.empty(), callback("org.acme.UsersResource", "delete").orElseThrow().authenticated());
    }

    @Test
    void observersServletsAndMains() {
        // an observer is a callback of its bean
        assertTrue(at("org.acme.Lifecycle", "onStart").isEmpty());
        final EntryPoint observer = callback("org.acme.Lifecycle", "onStart").orElseThrow();
        assertEquals(EntryPoint.OBSERVER, observer.kind());
        assertEquals(EntryPoint.Exposure.INTERNAL, observer.exposure());
        assertEquals(EntryPoint.SERVLET, at("org.acme.Servlet", "doGet").orElseThrow().kind());
        // a main only in a main class: the manifest's Main-Class, or a Quarkus main
        assertEquals(EntryPoint.MAIN, at("org.acme.Main", "main").orElseThrow().kind());
        assertTrue(at("org.acme.QMain", "main").isPresent());
        assertTrue(at("org.acme.Other", "main").isEmpty());
        assertTrue(at("org.acme.tool.Tool", "main").isEmpty());
    }

    @Test
    void staplersWebMethodsByAnnotationOrNameAndTypes() {
        // called on the object a URL leads to, so callbacks
        assertEquals(List.of("doBuild", "doCheckName", "doPage", "xml"),
                result.callbacks().get("org/acme/Job").stream().map(e -> e.method().name()).sorted().toList());
        assertEquals(EntryPoint.HTTP, callback("org.acme.Job", "doBuild").orElseThrow().kind());
        assertEquals(EntryPoint.Exposure.EXTERNAL, callback("org.acme.Job", "doBuild").orElseThrow().exposure());
    }

    @Test
    void librariesAreNotSearched() {
        assertTrue(at("org.other.LibResource", "get").isEmpty());
    }

    @Test
    void instantiatedClasses() {
        // beans in any artifact, service providers, and the classes declaring entry points
        assertTrue(result.instantiated().contains("org/acme/Lifecycle"), result.instantiated().toString());
        assertTrue(result.instantiated().contains("org/other/LibResource"));
        assertTrue(result.instantiated().contains("org/acme/Provider"));
        assertTrue(result.instantiated().contains("org/acme/RealmsResource"));
        // a class whose only entry point is static isn't, nor is one with only callbacks
        assertFalse(result.instantiated().contains("org/acme/Main"));
        assertFalse(result.instantiated().contains("org/acme/UsersResource"));
    }

    @Test
    void entryPointsAreOrderedByArtifactThenClassThenMember() {
        final List<String> order = result.entryPoints().stream()
                .map(e -> e.artifact().orElseThrow().artifactId() + " " + e.method())
                .collect(Collectors.toList());
        assertEquals(order.stream().sorted((a, b) -> {
            final int byArtifact = Integer.compare(a.startsWith("app") ? 0 : 1, b.startsWith("app") ? 0 : 1);
            return byArtifact != 0 ? byArtifact : a.compareTo(b);
        }).toList(), order);
    }
}
