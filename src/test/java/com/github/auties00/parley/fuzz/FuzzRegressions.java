package com.github.auties00.parley.fuzz;

import org.junit.jupiter.api.DynamicContainer;
import org.junit.jupiter.api.DynamicNode;
import org.junit.jupiter.api.DynamicTest;
import org.opentest4j.TestAbortedException;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Replays the seeds and the saved findings of the fuzz targets as plain tests, without Jazzer's agent.
///
/// For every `@FuzzTest` method of the given classes, the replay runs every seed of [FuzzTargets#seeds] and every
/// input saved under `src/test/resources/fuzz-regressions/<Class>/<method>/`, each within the target's time budget
/// of `tools/fuzz/targets.tsv`. A seed named `valid-<Kind>...` must be accepted by every step of its target and give
/// an output of kind `<Kind>`; every parser a target covers needs such a seed, so a target that silently rejects or
/// ignores everything fails. No input may be larger than the target's largest input, which libFuzzer would cut.
///
/// A replay counts what it planned, ran, and skipped, and how the inputs that ran ended (accepted, rejected,
/// failed); it fails when these do not add up, so a replay that ran nothing, or only part, is never clean.
public final class FuzzRegressions {
    /// The system property that turns the skip of an input rejected through a row of `fuzz-differences.tsv` the owner
    /// has not approved into a failure; the CI test jobs set it (ci.yml).
    public static final String STRICT_PROPERTY = "parley.fuzz.strict";

    private FuzzRegressions() {
        throw new AssertionError("FuzzRegressions cannot be instantiated");
    }

    /// The totals of every target of one replay.
    public static final class Totals {
        private final Map<String, Count> counts = new TreeMap<>();

        synchronized Count count(String target, int planned) {
            var count = new Count(target, planned);
            counts.put(target, count);
            return count;
        }

        /// Fails unless every target's inputs add up, and prints one line per target and the sum.
        public synchronized void check() {
            var planned = 0;
            var ended = 0;
            var lines = new ArrayList<String>();
            for (var count : counts.values()) {
                planned += count.planned;
                ended += count.ended();
                lines.add(count.line());
            }
            lines.forEach(System.out::println);
            var sum = "fuzz replay: " + counts.size() + " targets, planned " + planned + ", ended " + ended;
            System.out.println(sum);
            assertFalse(counts.isEmpty(), "no target was replayed");
            assertEquals(planned, ended, sum);
            for (var count : counts.values()) {
                assertTrue(count.adds(), count.line());
            }
        }
    }

    /// What became of the inputs of one target.
    static final class Count {
        private final String target;
        private final int planned;
        private int accepted;
        private int rejected;
        private int failed;
        private final Map<String, Integer> skipped = new TreeMap<>();

        Count(String target, int planned) {
            this.target = target;
            this.planned = planned;
        }

        synchronized int ended() {
            return accepted + rejected + failed + skipped.values().stream().mapToInt(Integer::intValue).sum();
        }

        synchronized boolean adds() {
            return planned == ended() && accepted + rejected + failed > 0;
        }

        synchronized String line() {
            var skips = skipped.values().stream().mapToInt(Integer::intValue).sum();
            return "  " + target + ": planned " + planned + ", run " + (accepted + rejected + failed)
                    + " (accepted " + accepted + ", rejected " + rejected + ", failed " + failed + "), skipped "
                    + skips + (skips == 0 ? "" : " " + skipped) + ", never ended " + (planned - ended());
        }

        synchronized void accepted() {
            accepted++;
        }

        synchronized void rejected() {
            rejected++;
        }

        synchronized void failed() {
            failed++;
        }

        synchronized void skipped(String reason) {
            skipped.merge(reason, 1, Integer::sum);
        }
    }

    /// {@return the replay tests of the fuzz targets of some classes, one container per target, and a last test that
    /// holds the totals to the plan}
    ///
    /// @param fuzzClasses the classes declaring `@FuzzTest` methods, each with a no-argument constructor
    public static Stream<DynamicNode> replay(Class<?>... fuzzClasses) throws IOException {
        var totals = new Totals();
        var nodes = new ArrayList<DynamicNode>();
        for (var fuzzClass : fuzzClasses) {
            var methods = FuzzTargets.methods(fuzzClass);
            if (methods.isEmpty()) {
                throw new IllegalArgumentException(fuzzClass.getName() + " declares no fuzz test");
            }
            for (var method : methods) {
                var name = fuzzClass.getSimpleName() + "." + method.getName();
                nodes.add(DynamicContainer.dynamicContainer(name, tests(totals, fuzzClass, method, name)));
            }
        }
        nodes.add(DynamicTest.dynamicTest("every input of every target ended", totals::check));
        return nodes.stream();
    }

    private static Stream<DynamicNode> tests(Totals totals, Class<?> fuzzClass, Method method, String name)
            throws IOException {
        var row = FuzzTargets.rows().get(name);
        var seeds = files(FuzzTargets.seeds(fuzzClass, method.getName()));
        var findings = files(FuzzTargets.regressions(fuzzClass, method.getName()));
        var count = totals.count(name, seeds.size() + findings.size());
        var tests = new ArrayList<DynamicNode>();
        tests.add(DynamicTest.dynamicTest("has a row in " + FuzzTargets.FILE, () -> assertTrue(row != null,
                name + " has no row in " + FuzzTargets.FILE + ": its input limit and time budget are unknown")));
        if (row == null) {
            return tests.stream();
        }
        tests.add(DynamicTest.dynamicTest("has a valid seed for every parser it covers", () -> {
            assertFalse(row.covers().isEmpty(), name + " covers no parser");
            for (var parser : row.covers()) {
                assertTrue(seeds.stream().anyMatch(seed -> parser.equals(kind(seed))),
                        "no seed valid-" + parser + "* in " + FuzzTargets.seeds(fuzzClass, method.getName()));
            }
        }));
        for (var seed : seeds) {
            var kind = kind(seed);
            tests.add(DynamicTest.dynamicTest("seed " + seed.getFileName(), seed.toUri(),
                    () -> input(count, fuzzClass, method, row, seed, kind)));
        }
        for (var finding : findings) {
            tests.add(DynamicTest.dynamicTest("finding " + finding.getFileName(), finding.toUri(),
                    () -> input(count, fuzzClass, method, row, finding, null)));
        }
        return tests.stream();
    }

    /// Runs one input and counts how it ended.
    private static void input(Count count, Class<?> fuzzClass, Method method, FuzzTargets.Row row, Path file,
                              String kind) throws Throwable {
        try {
            var data = Files.readAllBytes(file);
            assertTrue(data.length <= row.maxLen(), file + " has " + data.length + " bytes, more than the "
                    + row.maxLen() + " libFuzzer mutates up to");
            var run = invoke(fuzzClass, method, row.timeout(), data);
            if (run.inapplicableReason().isPresent()) {
                throw new TestAbortedException("input:inapplicable " + run.inapplicableReason().get());
            }
            var unapproved = run.differences().stream()
                    .filter(id -> !FuzzDifferences.rows().get(id).approved()).toList();
            if (!unapproved.isEmpty()) {
                var message = "rejected through rows the owner has not approved: " + unapproved + " (" + run + ")";
                if (Boolean.getBoolean(STRICT_PROPERTY)) {
                    throw new AssertionError(message);
                }
                throw new TestAbortedException("difference:unapproved " + message);
            }
            if (kind != null) {
                assertTrue(run.fullyAccepted(), "a valid seed must be accepted by every step: " + run);
                assertTrue(run.outputs().containsKey(kind), "a valid-" + kind + " seed must give an output of that "
                        + "kind: " + run);
            }
            if (run.fullyAccepted()) {
                count.accepted();
            } else {
                count.rejected();
            }
        } catch (TestAbortedException aborted) {
            var message = String.valueOf(aborted.getMessage());
            count.skipped(message.substring(0, Math.max(0, message.indexOf(' '))));
            throw aborted;
        } catch (Throwable failure) {
            count.failed();
            throw failure;
        }
    }

    /// {@return the run of one input through a target, within its time budget}
    private static FuzzRun invoke(Class<?> fuzzClass, Method method, Duration budget, byte[] input) {
        return assertTimeoutPreemptively(budget, () -> {
            Fuzz.clear();
            try {
                var constructor = fuzzClass.getDeclaredConstructor();
                constructor.setAccessible(true);
                method.setAccessible(true);
                method.invoke(constructor.newInstance(), (Object) input);
            } catch (InvocationTargetException exception) {
                throw exception.getCause();
            }
            var run = Fuzz.last();
            assertTrue(run.isPresent(), "the fuzz test did not start a run");
            return run.get();
        }, () -> "an input slower than the time budget of " + budget.toSeconds() + " s");
    }

    /// {@return the kind a seed named `valid-<Kind>...` must give an output of, or `null` for any other name}
    static String kind(Path seed) {
        var name = seed.getFileName().toString();
        if (!name.startsWith("valid-")) {
            return null;
        }
        var rest = name.substring("valid-".length());
        var end = rest.length();
        for (var i = 0; i < rest.length(); i++) {
            if (rest.charAt(i) == '-' || rest.charAt(i) == '.') {
                end = i;
                break;
            }
        }
        return rest.substring(0, end);
    }

    private static List<Path> files(Path directory) throws IOException {
        if (!Files.isDirectory(directory)) {
            return List.of();
        }
        try (var stream = Files.list(directory)) {
            return stream.filter(Files::isRegularFile).sorted().toList();
        }
    }
}
