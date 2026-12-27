package com.github.auties00.parley.harness.cost;

import org.junit.jupiter.api.DynamicContainer;
import org.junit.jupiter.api.DynamicNode;
import org.junit.jupiter.api.DynamicTest;
import org.opentest4j.AssertionFailedError;
import org.opentest4j.TestAbortedException;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

/// The cost rule, and the dynamic tests that apply it to [CostCase]s.
///
/// # The rule
///
/// Every step of a case is measured at sizes n, 4n and 16n in a JVM of its own, by two counters that depend on the
/// code and the input alone: the work the [WorkCounter] saw (method entries and loop iterations of the library) and
/// the bytes the measuring thread allocated. From one size to the next, each may grow at most [#SLACK] times the growth
/// of the input's units: 4.5 times for four times the units, so linear cost passes with room for hash tables that
/// resize between two sizes, and quadratic cost (16 times) fails at once. A step whose input does not grow (a hostile
/// packet of the same bytes at a larger distance) may not grow either, beyond the same slack.
///
/// No clock is read: the figures are the same on a loaded CI runner and an idle laptop, so a failure is a property of
/// the code, never of the host.
///
/// # Accounting
///
/// The checks of a case are planned from its declaration before anything runs: one per step, counter and pair of
/// sizes. Each ends as passed, failed, skipped (the measuring JVM cannot count allocation; a failure in CI) or
/// rejected (the run reported other steps, no work, a class it could not instrument, or did not finish). The last test
/// of every factory fails unless the outcomes add up to the plan, and the outcomes are written to
/// `target/cost/<ledger>.tsv`.
public final class CostCheck {
    /// The growth allowed beyond the growth of the input: 4.5 for 4 (the slack is for hash tables that resize).
    static final double SLACK = 4.5 / 4;
    /// The options of the measuring JVM: C1 only and no escape analysis, so an allocation the code makes is always
    /// made (C2 removes some once a method is compiled, at a moment the test does not control); scalar byte kernels,
    /// since the vectorized ones allocate until they are compiled; a fixed processor count, so pools sized by it do
    /// not change the figures from one host to another.
    private static final List<String> OPTIONS = List.of("-XX:TieredStopAtLevel=1", "-XX:-DoEscapeAnalysis",
            "-XX:ActiveProcessorCount=2", "-Xmx1g", "-Xss8m", "-Dparley.vector=false",
            "-Dsun.net.useExclusiveBind=false");
    /// The longest one measuring JVM may run.
    private static final long TIMEOUT_MINUTES = 20;

    private CostCheck() {
        throw new AssertionError();
    }

    /// The counters a step is judged by.
    enum Counter {
        WORK("work", "ticks"), ALLOCATION("allocated", "bytes");

        final String label;
        final String unit;

        Counter(String label, String unit) {
            this.label = label;
            this.unit = unit;
        }
    }

    /// How a planned check ended.
    enum Outcome {
        PASSED, FAILED, SKIPPED, REJECTED
    }

    /// {@return a container per case with its checks, then the ledger of the whole factory, written to
    /// `target/cost/<ledger>.tsv`}
    public static Stream<DynamicNode> of(String ledgerName, List<CostCase> cases) {
        var ledger = new Ledger(ledgerName);
        var nodes = new ArrayList<DynamicNode>();
        for (var costCase : cases) {
            var measured = new Measurement(costCase);
            var tests = new ArrayList<DynamicTest>();
            for (var step : costCase.steps()) {
                for (var counter : Counter.values()) {
                    var sizes = costCase.sizes();
                    for (var index = 1; index < sizes.length; index++) {
                        var from = index - 1;
                        var to = index;
                        var name = step + " " + counter.label + " " + sizes[from] + "->" + sizes[to];
                        var check = costCase.id() + "/" + step + "/" + counter.label + "/" + sizes[from] + "->"
                                + sizes[to];
                        ledger.plan(check);
                        tests.add(DynamicTest.dynamicTest(name, () -> ledger.run(check,
                                () -> judge(measured.report(), costCase, step, counter, from, to))));
                    }
                }
            }
            nodes.add(DynamicContainer.dynamicContainer(costCase.id(), tests));
        }
        nodes.add(DynamicTest.dynamicTest("every planned check ran", ledger::close));
        return nodes.stream();
    }

    /// {@return the report of `costCase`, measured in a JVM of its own}
    static Report measure(CostCase costCase) throws IOException, InterruptedException {
        return Report.parse(costCase, run(costCase));
    }

    /// Fails unless the step's counter grew within the rule from the size at `from` to the one at `to`, and returns
    /// the growth and its limit.
    static String judge(Report report, CostCase costCase, String step, Counter counter, int from, int to) {
        var sizes = costCase.sizes();
        var small = report.figure(step, sizes[from], counter);
        var large = report.figure(step, sizes[to], counter);
        var unitsFrom = report.units(sizes[from]);
        var unitsTo = report.units(sizes[to]);
        if (unitsFrom <= 0 || unitsTo < unitsFrom) {
            throw new Rejected("the input's units do not grow: " + unitsFrom + " then " + unitsTo);
        }
        if (counter == Counter.WORK && small <= 0) {
            throw new Rejected("no work counted at " + sizes[from] + ": the library was not instrumented");
        }
        var allowed = SLACK * unitsTo / unitsFrom;
        var growth = small == 0 ? large == 0 ? 1 : Double.POSITIVE_INFINITY : (double) large / small;
        if (large <= allowed * small) {
            return String.format(Locale.ROOT, "grew %.3fx, at most %.3fx (%d to %d %s)", growth, allowed, small, large,
                    counter.unit);
        }
        var message = new StringBuilder(String.format(Locale.ROOT,
                "%s %s grew %.2fx from size %d to %d (%d to %d %s), more than %.2fx: the input grew %.2fx (%d to %d"
                        + " units)", step, counter.label, growth, sizes[from], sizes[to], small, large, counter.unit,
                allowed, (double) unitsTo / unitsFrom, unitsFrom, unitsTo));
        message.append("; ").append(counter.label).append(" at every size:");
        for (var size : sizes) {
            message.append(' ').append(size).append('=').append(report.figure(step, size, counter));
        }
        var grown = report.grownMethods(step, sizes[from], sizes[to], allowed);
        if (!grown.isEmpty()) {
            message.append("; methods whose work grew past the input:");
            for (var method : grown) {
                message.append("\n    ").append(method);
            }
        }
        throw new AssertionFailedError(message.toString());
    }

    /// A check whose measurement cannot be judged: the run did not report what was planned.
    static final class Rejected extends RuntimeException {
        Rejected(String message) {
            super(message);
        }
    }

    /// The report of one case, run once and shared by its checks.
    private static final class Measurement {
        private final CostCase costCase;
        private Report report;
        private RuntimeException failure;

        Measurement(CostCase costCase) {
            this.costCase = costCase;
        }

        synchronized Report report() {
            if (report == null && failure == null) {
                try {
                    report = Report.parse(costCase, run(costCase));
                } catch (TestAbortedException | Rejected exception) {
                    failure = exception;
                } catch (Exception exception) {
                    var rejected = new Rejected("the measuring JVM failed: " + exception);
                    rejected.initCause(exception);
                    failure = rejected;
                }
            }
            if (failure != null) {
                throw failure;
            }
            return report;
        }
    }

    /// {@return the output of the measuring JVM for `costCase`}
    private static String run(CostCase costCase) throws IOException, InterruptedException {
        var command = new ArrayList<String>();
        command.add(Path.of(System.getProperty("java.home"), "bin", "java").toString());
        command.addAll(OPTIONS);
        command.add("--add-modules");
        command.add("jdk.incubator.vector");
        command.add("-cp");
        command.add(classPath());
        command.add(CostProbe.class.getName());
        command.add(costCase.workload().getName());
        var sizes = new StringBuilder();
        for (var size : costCase.sizes()) {
            sizes.append(sizes.isEmpty() ? "" : ",").append(size);
        }
        command.add(sizes.toString());
        var output = Files.createTempFile("parley-cost-" + costCase.id(), ".txt");
        try {
            var process = new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(output.toFile())
                    .start();
            if (!process.waitFor(TIMEOUT_MINUTES, TimeUnit.MINUTES)) {
                process.destroyForcibly().waitFor();
                throw new Rejected("the measuring JVM did not finish in " + TIMEOUT_MINUTES + " minutes: "
                        + tail(Files.readString(output, StandardCharsets.UTF_8)));
            }
            var text = Files.readString(output, StandardCharsets.UTF_8);
            if (process.exitValue() != 0) {
                if (text.contains("does not count the bytes a thread allocates")) {
                    skip("the measuring JVM cannot count allocation: " + tail(text));
                }
                throw new Rejected("the measuring JVM exited with " + process.exitValue() + ": " + tail(text));
            }
            return text;
        } finally {
            Files.deleteIfExists(output);
        }
    }

    /// Skips the calling check locally and fails it in CI, where every counter must be available.
    private static void skip(String reason) {
        if (System.getenv("CI") != null) {
            throw new Rejected("in CI: " + reason);
        }
        throw new TestAbortedException(reason);
    }

    private static String tail(String text) {
        return text.length() <= 4000 ? text : "..." + text.substring(text.length() - 4000);
    }

    /// {@return the class path of the measuring JVM: the test and library classes, then everything the test JVM has}
    private static String classPath() {
        var base = Path.of(System.getProperty("basedir", System.getProperty("user.dir")));
        var entries = new LinkedHashSet<String>();
        entries.add(base.resolve("target/test-classes").toString());
        entries.add(base.resolve("target/classes").toString());
        for (var property : new String[]{"jdk.module.path", "java.class.path"}) {
            var value = System.getProperty(property);
            if (value != null) {
                for (var entry : value.split(java.io.File.pathSeparator)) {
                    if (!entry.isBlank()) {
                        entries.add(entry);
                    }
                }
            }
        }
        return String.join(java.io.File.pathSeparator, entries);
    }

    /// The figures a measuring JVM reported.
    ///
    /// @param instrumented the classes the measuring JVM instrumented
    record Report(Map<Integer, Long> units, Map<String, long[]> figures,
                  Map<String, Map<String, Long>> methods, int instrumented) {
        /// {@return the report in `text`, rejected unless it holds exactly the steps and sizes `costCase` plans}
        static Report parse(CostCase costCase, String text) {
            var units = new HashMap<Integer, Long>();
            var figures = new HashMap<String, long[]>();
            var methods = new HashMap<String, Map<String, Long>>();
            var steps = new LinkedHashMap<Integer, List<String>>();
            var ended = false;
            var instrumented = 0;
            var uninstrumented = new ArrayList<String>();
            for (var line : text.lines().toList()) {
                var parts = line.split(" ", 5);
                switch (parts[0]) {
                    case "UNITS" -> units.put(Integer.parseInt(parts[1]), Long.parseLong(parts[2]));
                    case "STEP" -> {
                        var size = Integer.parseInt(parts[2]);
                        steps.computeIfAbsent(size, ignored -> new ArrayList<>()).add(parts[1]);
                        figures.put(parts[1] + " " + size, new long[]{Long.parseLong(parts[3]),
                                Long.parseLong(parts[4])});
                    }
                    case "METHOD" -> methods.computeIfAbsent(parts[1] + " " + parts[2], ignored -> new HashMap<>())
                            .put(parts[4], Long.parseLong(parts[3]));
                    case "INSTRUMENTED" -> instrumented = Integer.parseInt(parts[1]);
                    case "UNINSTRUMENTED" -> uninstrumented.add(line);
                    case "END" -> ended = true;
                    default -> {
                    }
                }
            }
            if (!ended) {
                throw new Rejected("the report is incomplete: " + tail(text));
            }
            if (!uninstrumented.isEmpty()) {
                throw new Rejected("classes the counter could not instrument, whose work would be missed: "
                        + uninstrumented);
            }
            for (var size : costCase.sizes()) {
                if (!costCase.steps().equals(steps.get(size))) {
                    throw new Rejected("at size " + size + " the workload reported the steps " + steps.get(size)
                            + ", not the planned " + costCase.steps());
                }
                if (!units.containsKey(size)) {
                    throw new Rejected("no units reported at size " + size);
                }
            }
            return new Report(units, figures, methods, instrumented);
        }

        long units(int size) {
            return units.get(size);
        }

        long figure(String step, int size, Counter counter) {
            return figures.get(step + " " + size)[counter.ordinal()];
        }

        /// {@return the busiest methods at `to` whose work grew more than `allowed` from `from`, with their ticks}
        List<String> grownMethods(String step, int from, int to, double allowed) {
            var before = methods.getOrDefault(step + " " + from, Map.of());
            var after = methods.getOrDefault(step + " " + to, Map.of());
            var grown = new ArrayList<String>();
            after.entrySet().stream().sorted(Map.Entry.<String, Long>comparingByValue().reversed()).forEach(entry -> {
                var earlier = before.get(entry.getKey());
                if (earlier == null || entry.getValue() > allowed * earlier) {
                    grown.add(entry.getKey() + ": " + (earlier == null ? "not among the busiest" : earlier) + " -> "
                            + entry.getValue() + " ticks");
                }
            });
            return grown;
        }
    }

    /// The planned checks of one factory and how each ended.
    private static final class Ledger {
        private final String owner;
        private final Map<String, Outcome> outcomes = new LinkedHashMap<>();
        private final Map<String, String> reasons = new HashMap<>();
        private final AtomicInteger planned = new AtomicInteger();

        Ledger(String owner) {
            this.owner = owner;
        }

        void plan(String check) {
            planned.incrementAndGet();
            outcomes.put(check, null);
        }

        void run(String check, java.util.function.Supplier<String> body) {
            try {
                record(check, Outcome.PASSED, body.get());
            } catch (TestAbortedException exception) {
                record(check, Outcome.SKIPPED, exception.getMessage());
                throw exception;
            } catch (Rejected exception) {
                record(check, Outcome.REJECTED, exception.getMessage());
                throw new AssertionFailedError("REJECTED: " + exception.getMessage(), exception);
            } catch (AssertionError exception) {
                record(check, Outcome.FAILED, exception.getMessage());
                throw exception;
            }
        }

        private synchronized void record(String check, Outcome outcome, String reason) {
            outcomes.put(check, outcome);
            reasons.put(check, reason == null ? "" : reason.lines().findFirst().orElse(""));
        }

        synchronized void close() throws IOException {
            var counts = new LinkedHashMap<Outcome, Integer>();
            for (var outcome : Outcome.values()) {
                counts.put(outcome, 0);
            }
            var notRun = new ArrayList<String>();
            var lines = new StringBuilder("check\toutcome\treason\n");
            for (var entry : outcomes.entrySet()) {
                if (entry.getValue() == null) {
                    notRun.add(entry.getKey());
                    lines.append(entry.getKey()).append("\tNOT_RUN\t\n");
                } else {
                    counts.merge(entry.getValue(), 1, Integer::sum);
                    lines.append(entry.getKey()).append('\t').append(entry.getValue()).append('\t')
                            .append(reasons.get(entry.getKey()).replace('\t', ' ')).append('\n');
                }
            }
            var summary = String.format(Locale.ROOT, "planned %d, passed %d, failed %d, skipped %d, rejected %d",
                    planned.get(), counts.get(Outcome.PASSED), counts.get(Outcome.FAILED),
                    counts.get(Outcome.SKIPPED), counts.get(Outcome.REJECTED));
            lines.append("# ").append(summary).append('\n');
            var directory = Path.of(System.getProperty("basedir", System.getProperty("user.dir")), "target", "cost");
            Files.createDirectories(directory);
            Files.writeString(directory.resolve(owner + ".tsv"), lines, StandardCharsets.UTF_8);
            var sum = counts.values().stream().mapToInt(Integer::intValue).sum();
            if (!notRun.isEmpty() || sum != planned.get()) {
                throw new AssertionFailedError(owner + ": the outcomes do not add up to the plan (" + summary
                        + "); not run: " + notRun);
            }
        }
    }
}
