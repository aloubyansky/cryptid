package io.github.aloubyansky.cryptid.bytecode;

import java.io.IOException;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;
import java.util.function.Predicate;

import io.github.aloubyansky.cryptid.program.Calls;
import io.github.aloubyansky.cryptid.program.ClassInfo;
import io.github.aloubyansky.cryptid.program.Hierarchy;
import io.github.aloubyansky.cryptid.program.Program;
import io.github.aloubyansky.cryptid.util.Parallel;

/**
 * The analyzer of each artifact, made when it's first needed, and what they tell each other: what
 * methods return and static fields hold that another artifact's interpretations read, published by
 * the artifact having them each time it changes.
 *
 * <p>
 * Workers interpret, an artifact by one of them at a time; between rounds nothing changes.
 */
final class ArtifactAnalyses {

    private final Program program;
    private final Set<String> analyzedClasses;
    private final KeptResults kept;
    private final FieldsApart fields;
    private final SiteIds siteIds;
    /** The calls whose order is recorded, as an artifact sees them, see {@link Analyzer#recordOrderOf}. */
    private final Function<Program.Artifact, Predicate<CallSite>> orderOf;
    /** artifact path -> its analyzer, as workers drive it */
    private final Map<String, Workers.Site> analyses = new ConcurrentHashMap<>();
    /** Interprets in the sites, in rounds. */
    private final Workers workers = new Workers();
    /** method of an artifact -> its summary as published to readers in other artifacts */
    private final Map<Node, Published<ExternalReturns.Summary>> published = new ConcurrentHashMap<>();
    /** static field of an artifact -> its value as published to readers in other artifacts */
    private final Map<Node, Published<AVal.Passed>> publishedFields = new ConcurrentHashMap<>();
    private final AtomicLong summarized = new AtomicLong();
    private final AtomicLong nanos = new AtomicLong();

    ArtifactAnalyses(Program program, KeptResults kept, FieldsApart fields, SiteIds siteIds,
            Function<Program.Artifact, Predicate<CallSite>> orderOf) {
        this.program = program;
        this.analyzedClasses = program.classNames();
        this.kept = kept;
        this.fields = fields;
        this.siteIds = siteIds;
        this.orderOf = orderOf;
    }

    /** An artifact's analyzer, its classes read once; {@code null} if it isn't one of the program's. */
    private Workers.Site site(String artifact) {
        final Program.Artifact src = program.artifact(artifact);
        if (src == null) {
            return null;
        }
        return analyses.computeIfAbsent(artifact, k -> {
            final long t0 = System.nanoTime();
            final Analyzer a = new Analyzer(program.models(src.jar()));
            a.siteIds(siteIds.of(artifact));
            a.recordOrderOf(orderOf.apply(src));
            a.externalReturns(new SiteReturns(artifact));
            a.analyzedClasses(analyzedClasses);
            a.keepLatest();
            a.onExported(method -> publish(artifact, a, method));
            a.onExportedField(field -> publishField(artifact, a, field));
            nanos.addAndGet(System.nanoTime() - t0);
            return new Workers.Site(a);
        });
    }

    /** The analyzer of an artifact of the program, its classes read if they aren't yet. */
    Analyzer of(String artifact) {
        final Workers.Site site = site(artifact);
        if (site == null) {
            throw new IllegalArgumentException("Not an artifact of the program: " + artifact);
        }
        return site.analyzer;
    }

    /** The analyzer of an artifact, or {@code null} if it hasn't been needed yet. */
    Analyzer known(String artifact) {
        final Workers.Site s = analyses.get(artifact);
        return s == null ? null : s.analyzer;
    }

    /** The artifacts whose analyzers were needed so far, sorted. */
    Set<String> artifacts() {
        return new TreeSet<>(analyses.keySet());
    }

    /** Has methods of an artifact interpreted by {@link #interpret}; none if it isn't analyzed. */
    void ask(String artifact, Collection<String> methods) {
        final Workers.Site site = site(artifact);
        if (site != null) {
            workers.post(site, () -> site.analyzer.ask(methods));
        }
    }

    /** Has what reads fields of objects interpreted again by {@link #interpret}. */
    void heldChanged(List<String> fields) {
        for (Workers.Site site : analyses.values()) {
            workers.post(site, () -> site.analyzer.heldChanged(fields));
        }
    }

    /** Interprets what was asked for, and what that depends on in any artifact, until nothing is left. */
    void interpret(Parallel parallel) throws IOException {
        parallel.apply(Collections.nCopies(parallel.threads(), workers), w -> {
            w.work();
            return null;
        });
    }

    /** The number of methods interpreted, for logging. */
    long interpretations() {
        return workers.interpretations();
    }

    /** The number of methods summarized for other artifacts, for logging. */
    long summarized() {
        return summarized.get();
    }

    /** The time spent reading and interpreting, for logging: milliseconds, summed over threads. */
    long millis() {
        return nanos.get() / 1_000_000 + workers.millis();
    }

    /** A method of an artifact, {@code owner.name+descriptor} as referenced. */
    private record Node(String artifact, String method) {
    }

    /** A published value of a method or static field of an artifact, as read from other artifacts. */
    private static final class Published<T> {
        /** Whether it's made, and what it is: {@code null} if nothing is known. */
        private volatile boolean made;
        private volatile T value;
        /** The artifacts whose interpretations read it, to be told when it changes. */
        private final Set<String> subscribers = ConcurrentHashMap.newKeySet();
        /** Whether its artifact has been asked to make it. */
        private final AtomicBoolean requested = new AtomicBoolean();

        /** Returns the published value, or {@code pending} if not made yet. */
        T read(T pending) {
            return made ? value : pending;
        }
    }

    private Published<ExternalReturns.Summary> published(Node n) {
        return published.computeIfAbsent(n, k -> new Published<>());
    }

    /** The published state of a static field of an artifact. */
    private Published<AVal.Passed> publishedField(Node n) {
        return publishedFields.computeIfAbsent(n, k -> new Published<>());
    }

    /** The method of another analyzed artifact a call from an artifact runs exactly, or {@code null}. */
    private Node node(String from, String call) {
        final int dot = call.indexOf('.');
        final String owner = call.substring(0, dot);
        if (!analyzedClasses.contains(owner)) {
            return null;
        }
        final Hierarchy.View view = program.artifact(from).view();
        final String artifact = view.artifactOf(owner);
        if (artifact == null || artifact.equals(from) || program.artifact(artifact) == null) {
            return null;
        }
        return Calls.runsNamed(view, call) ? new Node(artifact, call) : null;
    }

    /**
     * Any declared method (exact or dispatchable) of another analyzed artifact, or {@code null}.
     *
     * @param from the calling artifact
     * @param call {@code owner.name+descriptor}
     * @return the target node in another artifact, or {@code null}
     */
    private Node methodNode(String from, String call) {
        final int dot = call.indexOf('.');
        if (dot < 0) {
            return null;
        }
        final String owner = call.substring(0, dot);
        if (!analyzedClasses.contains(owner)) {
            return null;
        }
        final Hierarchy.View view = program.artifact(from).view();
        final String artifact = view.artifactOf(owner);
        if (artifact == null || artifact.equals(from) || program.artifact(artifact) == null) {
            return null;
        }
        final ClassInfo info = view.get(owner);
        return info != null && info.methods().contains(call.substring(dot + 1)) ? new Node(artifact, call) : null;
    }

    /**
     * Resolves a virtual or interface call on a concrete receiver class to the implementing method
     * in another analyzed artifact, or {@code null}.
     *
     * @param from the calling artifact
     * @param receiverType internal name of the receiver's concrete class
     * @param member {@code name+descriptor}
     * @return the implementing method {@code owner.name+descriptor} in another artifact, or {@code null}
     */
    private String resolveDispatch(String from, String receiverType, String member) {
        final Hierarchy.View view = program.artifact(from).view();
        final String method = Calls.runOn(view, receiverType, member);
        if (method == null) {
            return null;
        }
        final String artifact = view.artifactOf(method.substring(0, method.indexOf('.')));
        return artifact != null && !artifact.equals(from) && program.artifact(artifact) != null ? method : null;
    }

    /** The static field of another analyzed artifact as seen from {@code from}, or {@code null}. */
    private Node fieldNode(String from, String field) {
        final int dot = field.indexOf('.');
        if (dot < 0) {
            return null;
        }
        final String owner = field.substring(0, dot);
        if (!analyzedClasses.contains(owner)) {
            return null;
        }
        final String artifact = program.artifact(from).view().artifactOf(owner);
        if (artifact == null || artifact.equals(from) || program.artifact(artifact) == null) {
            return null;
        }
        return new Node(artifact, field);
    }

    /** Has a method's artifact interpret it, with what it depends on, and publish its summary each time it does. */
    private void request(Node n) {
        if (!published(n).requested.compareAndSet(false, true)) {
            return;
        }
        final Workers.Site site = site(n.artifact());
        workers.post(site, () -> {
            final Analyzer a = site.analyzer;
            if (!a.ask(List.of(n.method())).isEmpty()) {
                // nothing to interpret: what it returns isn't known
                publish(n, null);
            } else if (a.export(n.method())) {
                publish(n.artifact(), a, n.method());
            }
        });
    }

    /** Has a static field's artifact interpret its writers, and publish its value as it settles or grows. */
    private void requestField(Node n) {
        if (!publishedField(n).requested.compareAndSet(false, true)) {
            return;
        }
        final Workers.Site site = site(n.artifact());
        workers.post(site, () -> {
            final Analyzer a = site.analyzer;
            if (a.askField(n.method())) {
                publishField(n, null);
            } else if (a.exportField(n.method())) {
                publishField(n.artifact(), a, n.method());
            }
        });
    }

    /** Publishes a static field's value as its artifact left it, holding the analyzer's monitor. */
    private void publishField(String artifact, Analyzer a, String field) {
        publishField(new Node(artifact, field), a.fieldSummary(field));
    }

    /**
     * Publishes a static field's value if it changed, telling the artifacts reading it.
     */
    private void publishField(Node n, AVal.Passed value) {
        final Published<AVal.Passed> p = publishedField(n);
        if (p.made && Objects.equals(p.value, value)) {
            return;
        }
        p.value = value;
        p.made = true;
        final List<String> field = List.of(n.method());
        for (String reader : p.subscribers) {
            final Workers.Site site = analyses.get(reader);
            workers.post(site, () -> site.analyzer.externalFieldsChanged(field));
        }
    }

    /** Publishes a method's summary as its artifact's interpretation left it, holding the analyzer's monitor. */
    private void publish(String artifact, Analyzer a, String method) {
        publish(new Node(artifact, method), a.exportedSummary(method));
    }

    /**
     * Publishes a summary if it changed, telling the artifacts reading it.
     */
    private void publish(Node n, ExternalReturns.Summary summary) {
        final Published<ExternalReturns.Summary> p = published(n);
        if (p.made && Objects.equals(p.value, summary)) {
            return;
        }
        p.value = summary;
        if (!p.made) {
            p.made = true;
            if (summary != null) {
                summarized.incrementAndGet();
            }
        }
        final List<String> call = List.of(n.method());
        for (String reader : p.subscribers) {
            final Workers.Site site = analyses.get(reader);
            workers.post(site, () -> site.analyzer.externalChanged(call));
        }
    }

    /**
     * What methods of other artifacts return, as an artifact reads them: it's told of a summary's
     * changes by a message to its site.
     */
    private final class SiteReturns implements ExternalReturns {
        private final String artifact;

        SiteReturns(String artifact) {
            this.artifact = artifact;
        }

        @Override
        public String inheritedTarget(String named, boolean special) {
            final int dot = named.lastIndexOf('.', named.indexOf('('));
            if (named.charAt(dot + 1) == '<') {
                return null;
            }
            final String method = resolveDispatch(artifact, named.substring(0, dot), named.substring(dot + 1));
            return method != null && (special || Calls.runsNamed(program.artifact(artifact).view(), method)) ? method : null;
        }

        @Override
        public String dispatchTarget(String receiverType, String member) {
            return resolveDispatch(artifact, receiverType, member);
        }

        @Override
        public AVal held(String method, String field, Collection<Integer> objects, AVal value) {
            return fields.held(artifact, method, field, objects, value);
        }

        @Override
        public AVal heldOnceKnown(String method, String field, Collection<Integer> objects, AVal value) {
            return fields.heldOnceKnown(artifact, method, field, objects, value);
        }

        @Override
        public void requestHeld(String field) {
            fields.requestHeld(field);
        }

        @Override
        public AVal.Passed evaluated(String call, List<Object> bound) {
            final Node n = methodNode(artifact, call);
            final Published<ExternalReturns.Summary> p = n == null ? null : published.get(n);
            // not asked for: a call evaluated is one the method's own interpretation read, which did;
            // the specialized results the analyzer keeps aren't invalidated after
            if (p == null || !p.made || p.value == null) {
                return null;
            }
            final Analyzer analyzer = known(n.artifact());
            if (analyzer == null) {
                return null;
            }
            return analyzer.returnGiven(n.method(), MethodInput.ofParams(bound));
        }

        @Override
        public AVal.Passed returnedGiven(String target, GivenObjects classes) {
            final Node n = methodNode(artifact, target);
            final Analyzer analyzer = n == null ? null : known(n.artifact());
            return analyzer == null ? null : analyzer.returnGiven(n.method(), classes);
        }

        @Override
        public void need(String method) {
            final Node n = methodNode(artifact, method);
            if (n == null) {
                kept.of(artifact, List.of(method));
                return;
            }
            if (!published(n).made) {
                // published by the round, also if the method was interpreted without being asked for from elsewhere
                ArtifactAnalyses.this.request(n);
                kept.need(n.artifact(), n.method());
            }
        }

        @Override
        public boolean open() {
            return kept.open();
        }

        @Override
        public boolean inOtherArtifact(String internalName) {
            if (!analyzedClasses.contains(internalName)) {
                return false;
            }
            final String owner = program.artifact(artifact).view().artifactOf(internalName);
            return owner != null && !owner.equals(artifact);
        }

        @Override
        public ExternalReturns.Summary returned(String call) {
            final Node n = node(artifact, call);
            return n == null ? null : readMethod(n);
        }

        @Override
        public ExternalReturns.Summary dispatched(String target) {
            final Node n = methodNode(artifact, target);
            return n == null ? null : readMethod(n);
        }

        /** Has this site told of changes to {@code n}'s summary, and returns it as it is. */
        private ExternalReturns.Summary readMethod(Node n) {
            final Published<ExternalReturns.Summary> p = published(n);
            // before reading it: told of a change made after the read
            p.subscribers.add(artifact);
            return p.read(PENDING_SUMMARY);
        }

        @Override
        public void request(String method) {
            final Node n = methodNode(artifact, method);
            if (n != null) {
                ArtifactAnalyses.this.request(n);
            }
        }

        @Override
        public AVal.Passed field(String field) {
            final Node n = fieldNode(artifact, field);
            if (n == null) {
                return null;
            }
            final Published<AVal.Passed> p = publishedField(n);
            p.subscribers.add(artifact);
            return p.read(PENDING);
        }

        @Override
        public void requestField(String field) {
            final Node n = fieldNode(artifact, field);
            if (n != null) {
                ArtifactAnalyses.this.requestField(n);
            }
        }
    }
}
