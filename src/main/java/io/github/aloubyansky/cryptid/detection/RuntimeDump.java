package io.github.aloubyansky.cryptid.detection;

import io.github.aloubyansky.cryptid.bytecode.CallSite;
import io.github.aloubyansky.cryptid.bytecode.Callers;
import io.github.aloubyansky.cryptid.bytecode.Flow;
import io.github.aloubyansky.cryptid.bytecode.StaticField;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * TEMPORARY, for measuring roadmap task 2b: with {@code -Dcryptid.runtimeDump=<file>}, writes per
 * algorithm-choosing argument its unresolved gaps, static field names, selected constants, and for
 * each value nothing is known about the call (or caller site) producing it, for classifying its
 * producer in the bytecode; and per site reporting values, how many and whether open, for
 * attributing what widened them (roadmap: what widens values). Removed once task 2b is done.
 */
final class RuntimeDump {

    private static final String FILE = System.getProperty("cryptid.runtimeDump");

    private RuntimeDump() {}

    static void write(Loc loc, CallSite cs, int index, String factory, Flow.Values values) {
        if (FILE == null) {
            return;
        }
        final StringBuilder sb = new StringBuilder();
        final String api = cs.owner().substring(cs.owner().lastIndexOf('/') + 1) + "#" + cs.name() + "@" + index + ":" + factory;
        final int found = values.local().size() + values.fromCallers().size();
        // per site reporting values: how many, whether open, and where to find the argument
        if (!values.local().isEmpty() && loc.code() != null) {
            final StringBuilder kinds = new StringBuilder();
            for (Flow.Gap g : values.gaps()) {
                kinds.append(g.kind()).append(g.at() == null ? "" : "@caller").append(',');
            }
            sb.append("vals\tlocal\t").append(loc.file()).append(':').append(cs.line()).append('\t').append(api).append('\t').append(loc.code().artifact())
                    .append('\t').append(cs.method()).append('\t').append(cs.line()).append('\t').append(cs.owner()).append('\t').append(cs.name()).append('\t')
                    .append(cs.descriptor()).append('\t').append(index).append('\t').append(values.local().size()).append('\t')
                    .append(values.has(Flow.Kind.OPEN) || values.has(Flow.Kind.TOO_MANY)).append('\t').append(kinds).append('\n');
        }
        final Map<Callers.Site, List<Callers.Hit>> bySite = new LinkedHashMap<>();
        for (Callers.Hit h : values.fromCallers()) {
            bySite.computeIfAbsent(h.site(), k -> new ArrayList<>()).add(h);
        }
        for (Map.Entry<Callers.Site, List<Callers.Hit>> e : bySite.entrySet()) {
            final Callers.Site s = e.getKey();
            boolean open = false;
            final Set<Integer> at = new TreeSet<>();
            for (Callers.Hit h : e.getValue()) {
                open |= h.open();
                for (int p = 0; p < s.args().length; p++) {
                    final Callers.Arg a = s.args()[p];
                    if (a != null && (a.value().consts().contains(h.value()) || a.chosen().stream().anyMatch(c -> c.value().equals(h.value())))) {
                        at.add(p);
                    }
                }
            }
            sb.append("vals\tcaller\t").append(s.file()).append(':').append(s.line()).append('\t').append(api).append('\t').append(s.artifact())
                    .append('\t').append(s.callerMethod()).append('\t').append(s.line()).append('\t').append('-').append('\t').append(s.name()).append('\t')
                    .append(s.signature()).append('\t').append(at).append('\t').append(e.getValue().size()).append('\t').append(open).append('\t')
                    .append(s.index()).append('\n');
        }
        for (Flow.Gap g : values.gaps()) {
            if (g.unresolved()) {
                sb.append(g.at() == null ? "call\t" + loc.file() + ':' + cs.line() : "caller\t" + g.at().file() + ':' + g.at().line())
                        .append('\t').append(api).append('\t').append(found).append('\t').append(g.kind()).append('\n');
            }
        }
        if (found == 0) {
            for (Flow.Gap g : values.gaps()) {
                if (g.kind() == Flow.Kind.UNKNOWN && g.at() == null && loc.code() != null) {
                    sb.append("producer\tcall\t").append(loc.file()).append(':').append(cs.line()).append('\t').append(api).append('\t')
                            .append(loc.code().artifact()).append('\t').append(cs.method()).append('\t').append(cs.line()).append('\t')
                            .append(cs.owner()).append('\t').append(cs.name()).append('\t').append(cs.descriptor()).append('\t').append(index).append('\n');
                } else if (g.kind() == Flow.Kind.CALLER_UNKNOWN && g.at() != null) {
                    final var s = g.at();
                    for (int p = 0; p < s.args().length; p++) {
                        final var a = s.args()[p];
                        if (a != null && a.value().isEmpty() && a.chosen().isEmpty()) {
                            sb.append("producer\tcaller\t").append(s.file()).append(':').append(s.line()).append('\t').append(api).append('\t')
                                    .append(s.artifact()).append('\t').append(s.callerMethod()).append('\t').append(s.line()).append('\t')
                                    .append('-').append('\t').append(s.name()).append('\t').append(s.signature()).append('\t').append(p).append('\n');
                        }
                    }
                }
            }
        }
        for (Object c : values.local()) {
            if (c instanceof StaticField f) {
                sb.append("static\t").append(loc.file()).append(':').append(cs.line()).append('\t').append(api).append('\t').append(f.owner()).append('.').append(f.name()).append('\n');
            }
        }
        for (var h : values.fromCallers()) {
            if (h.value() instanceof StaticField f) {
                sb.append("static\t").append(h.site().file()).append(':').append(h.site().line()).append('\t').append(api).append('\t').append(f.owner()).append('.').append(f.name()).append('\n');
            }
        }
        final var arg = cs.args()[index];
        if (arg.selectors() != 0 && !arg.consts().isEmpty()) {
            sb.append("selected\t").append(loc.file()).append(':').append(cs.line()).append('\t').append(api).append('\t')
                    .append(arg.consts()).append('\t').append(Long.toBinaryString(arg.selectors())).append('\n');
        }
        if (sb.isEmpty()) {
            sb.append("none\t").append(loc.file()).append(':').append(cs.line()).append('\t').append(api).append('\t').append(found).append('\n');
        }
        synchronized (RuntimeDump.class) {
            try {
                Files.writeString(Path.of(FILE), sb, StandardCharsets.UTF_8, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }
    }
}
