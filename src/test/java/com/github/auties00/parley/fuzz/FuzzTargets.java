package com.github.auties00.parley.fuzz;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/// The table of the fuzz targets, `tools/fuzz/targets.tsv`: for each target its largest input, its time budget per
/// input, the parsers it reaches, and the reason for the size.
///
/// The largest input is the size of a realistic input of its format, which libFuzzer mutates up to (`-max_len`),
/// not a blanket cap. The time budget is what one input may take before it is a finding, in a replay and while
/// fuzzing (`-timeout`). The parsers a target covers each need a seed `valid-<Parser>...` that the target accepts
/// with an output of that kind, so that no parser counts as covered by a target that never reaches it.
public final class FuzzTargets {
    /// The table, relative to the project directory.
    public static final Path FILE = Path.of("tools", "fuzz", "targets.tsv");

    /// The name of Jazzer's annotation, matched by name so that a class path without Jazzer fails loudly.
    public static final String FUZZ_TEST = "com.code_intelligence.jazzer.junit.FuzzTest";

    private static Map<String, Row> rows;

    private FuzzTargets() {
        throw new AssertionError("FuzzTargets cannot be instantiated");
    }

    /// One row of the table.
    ///
    /// @param target  the target, `Class.method`
    /// @param maxLen  the largest input, in bytes
    /// @param timeout the time one input may take
    /// @param covers  the parsers the target reaches, each with a valid seed of its own
    /// @param reason  why the largest input is that size
    public record Row(String target, int maxLen, Duration timeout, List<String> covers, String reason) {
    }

    /// {@return every row, by target}
    public static synchronized Map<String, Row> rows() {
        if (rows == null) {
            var read = new LinkedHashMap<String, Row>();
            try {
                for (var line : Files.readAllLines(FILE)) {
                    if (line.isBlank() || line.startsWith("#")) {
                        continue;
                    }
                    var fields = line.split("\t", -1);
                    if (fields.length != 5) {
                        throw new IllegalStateException(FILE + ": a row needs 5 fields: " + line);
                    }
                    var covers = Arrays.stream(fields[3].split(",")).map(String::strip).filter(s -> !s.isEmpty())
                            .toList();
                    var row = new Row(fields[0], Integer.parseInt(fields[1]),
                            Duration.ofSeconds(Integer.parseInt(fields[2])), covers, fields[4]);
                    if (read.put(row.target(), row) != null) {
                        throw new IllegalStateException(FILE + ": two rows of " + row.target());
                    }
                }
            } catch (IOException exception) {
                throw new UncheckedIOException(exception);
            }
            rows = Map.copyOf(read);
        }
        return rows;
    }

    /// {@return the fuzz test methods of a class, by name}
    public static List<Method> methods(Class<?> fuzzClass) {
        return Arrays.stream(fuzzClass.getDeclaredMethods())
                .filter(FuzzTargets::isFuzzTest)
                .sorted(Comparator.comparing(Method::getName))
                .toList();
    }

    /// {@return whether a method carries Jazzer's `@FuzzTest`}
    public static boolean isFuzzTest(Method method) {
        return Arrays.stream(method.getAnnotations())
                .anyMatch(annotation -> annotation.annotationType().getName().equals(FUZZ_TEST));
    }

    /// {@return the directory of a target's seeds, where Jazzer looks for them: the test resources of the class's
    /// package, under `<Class>Inputs/<method>`}
    public static Path seeds(Class<?> fuzzClass, String method) {
        return Path.of("src", "test", "resources", fuzzClass.getPackageName().replace('.', '/'),
                fuzzClass.getSimpleName() + "Inputs", method);
    }

    /// {@return the directory of a target's saved findings}
    public static Path regressions(Class<?> fuzzClass, String method) {
        return Path.of("src", "test", "resources", "fuzz-regressions", fuzzClass.getSimpleName(), method);
    }
}
