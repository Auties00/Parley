package com.github.auties00.parley.it;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/// Checks that every JMH benchmark under `jmh/src` has an entry in `jmh/allocation-baseline.json`, which the CI
/// allocation gate needs for every benchmark it measures, so a branch that adds a benchmark without recording its
/// baseline fails here instead of only in the JMH smoke job. The benchmarks are read from the sources: a `@Benchmark`
/// method counts by its `@Group` name when it has one, and a concrete class inherits the benchmarks of the benchmark
/// class it extends.
@DisplayName("The JMH allocation baseline")
class AllocationBaselineTest {
    private static final Path SOURCES = Path.of("jmh", "src", "main", "java");
    private static final Path BASELINE = Path.of("jmh", "allocation-baseline.json");
    private static final Pattern PACKAGE = Pattern.compile("(?m)^package ([\\w.]+);");
    private static final Pattern CLASS = Pattern.compile(
            "(?m)^public (abstract )?(?:final )?class (\\w+)(?:<[^>]*>)?(?: extends (\\w+))?");
    private static final Pattern BENCHMARK = Pattern.compile(
            "@Benchmark\\b((?:\\s*@\\w+(?:\\([^)]*\\))?)*)\\s*public [^(]*?(\\w+)\\(");
    private static final Pattern GROUP = Pattern.compile("@Group\\(\"(\\w+)\"\\)");
    private static final Pattern KEY = Pattern.compile("(?m)^\\s*\"([^\"\\[]+)(?:\\[[^\"]*])?\"\\s*:");

    /// A benchmark class read from its source.
    private record BenchmarkClass(String name, boolean isAbstract, String superclass, List<String> benchmarks) {
    }

    @Test
    @DisplayName("has an entry for every benchmark in jmh/src")
    void everyBenchmarkHasABaseline() throws IOException {
        var recorded = new TreeSet<String>();
        var keys = KEY.matcher(Files.readString(BASELINE));
        while (keys.find()) {
            recorded.add(keys.group(1));
        }
        var benchmarks = benchmarks();
        assertFalse(benchmarks.isEmpty(), "the sources declare benchmarks");
        var missing = new TreeSet<>(benchmarks);
        missing.removeAll(recorded);
        assertEquals(Set.of(), missing, "benchmarks without an allocation baseline; record them with "
                + "jmh/check-allocation.py --write from a run with the CI smoke flags");
    }

    /// {@return the full names JMH gives the benchmarks of the sources, without parameters}
    private static Set<String> benchmarks() throws IOException {
        var classes = new HashMap<String, BenchmarkClass>();
        try (var sources = Files.walk(SOURCES)) {
            for (var source : sources.filter(path -> path.toString().endsWith(".java")).toList()) {
                var text = Files.readString(source).replace("\r\n", "\n");
                var declaration = CLASS.matcher(text);
                var packageName = PACKAGE.matcher(text);
                if (!declaration.find() || !packageName.find()) {
                    continue;
                }
                var names = new ArrayList<String>();
                var benchmark = BENCHMARK.matcher(text);
                while (benchmark.find()) {
                    var group = GROUP.matcher(benchmark.group(1));
                    var name = group.find() ? group.group(1) : benchmark.group(2);
                    if (!names.contains(name)) {
                        names.add(name);
                    }
                }
                var simpleName = declaration.group(2);
                classes.put(simpleName, new BenchmarkClass(packageName.group(1) + "." + simpleName,
                        declaration.group(1) != null, declaration.group(3), names));
            }
        }
        var result = new TreeSet<String>();
        for (var type : classes.values()) {
            if (type.isAbstract()) {
                continue;
            }
            for (var current = type; current != null; current = current.superclass() == null ? null
                    : classes.get(current.superclass())) {
                for (var name : current.benchmarks()) {
                    result.add(type.name() + "." + name);
                }
            }
        }
        return result;
    }

    @Test
    @DisplayName("reads benchmarks, groups and inherited benchmarks from the sources")
    void readsTheSources() throws IOException {
        Map<String, Boolean> expected = Map.of(
                "com.github.auties00.parley.dtls.DtlsTransportBenchmark.oneWay", true,
                "com.github.auties00.parley.dtls.DtlsTransportBenchmark.sendReceive", false,
                "com.github.auties00.parley.datachannel.DataChannelRecordedBenchmark.binary", true,
                "com.github.auties00.parley.dtls.DtlsRecordBenchmark.replay", true);
        var benchmarks = benchmarks();
        expected.forEach((name, present) -> assertEquals(present, benchmarks.contains(name), name));
    }
}
