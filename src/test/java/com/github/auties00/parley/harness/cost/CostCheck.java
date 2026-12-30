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
/// Every step of a case is measured at sizes n, 4n and 16n in a JVM of its own, by three counters that depend on the
/// code and the input alone: the work the [WorkCounter] saw (method entries and loop iterations of the library), the
/// bytes the measuring thread allocated, and the JDK work of the library's calls into the JDK methods whose cost grows
/// with their input ([JdkWork]: elements shifted or searched, characters searched, slots copied). From one size to the
/// next, each may grow at most [#SLACK] times the growth of the input's units: 4.5 times for four times the units, so
/// linear cost passes with room for hash tables that resize between two sizes, and quadratic cost (16 times) fails at
/// once. A step whose input does not grow (a hostile packet of the same bytes at a larger distance) may not grow either,
/// beyond the same slack.
///
/// A case may also declare [CostCase.Ceiling]s: a hostile step's work at each size may be at most a stated factor of an
/// ordinary step's work at the same size (one hostile RED packet against one ordinary packet, for example), a bound a
/// growth rule cannot give, since a constant cost per unit grows linearly. Each ceiling names where its factor comes
/// from.
///
/// No clock is read: the figures are the same on a loaded CI runner and an idle laptop, so a failure is a property of
/// the code, never of the host.
///
/// # Baselines per unit
///
/// The growth rule cannot see a cost that stays linear but grows by a constant per unit (one more allocation per
/// packet). Each step and counter is therefore also compared, at the largest size, with its figure in
/// `per-unit-baseline.tsv` (a resource beside this class): an `approved` row must be met exactly where its gate
/// applies (`all`, or the one platform whose figure it is, for a figure that depends on the OS); a `proposed` row,
/// recorded from a run and not yet approved by the owner, and a missing row are a skip whose reason says how the run
/// compares with it, and a failure under `parley.harness.strict`. The counters depend on the bytecode the run
/// executes, and the random values the library draws are fixed in the measuring JVM ([FixedRandom], [CostProbe]),
/// so that bytecode does not change from one run to the next. Every run writes what it measured, in the same form,
/// to `target/cost/per-unit-observed.tsv`.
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
    /// The longest one measuring JVM may run: under the five-minute budget the hang watchdog gives every dynamic test
    /// (`junit-platform.properties`), so a measuring JVM that never ends is reported as such, and destroyed, before
    /// the test's own budget fires. The longest case measures in under 30 seconds.
    private static final long TIMEOUT_SECONDS = 240;

    private CostCheck() {
        throw new AssertionError();
    }

    /// The counters a step is judged by.
    enum Counter {
        WORK("work", "ticks"), ALLOCATION("allocated", "bytes"), JDK_WORK("jdk-work", "JDK steps"),
        JDK_BULK("jdk-bulk", "JDK bulk steps");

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
            for (var step : costCase.steps()) {
                for (var counter : Counter.values()) {
                    var check = costCase.id() + "/" + step + "/" + counter.label + "/per-unit";
                    ledger.plan(check);
                    tests.add(DynamicTest.dynamicTest(step + " " + counter.label + " per unit", () -> ledger.run(check,
                            () -> judgeBaseline(measured.report(), costCase, step, counter))));
                }
            }
            for (var ceiling : costCase.ceilings()) {
                for (var size : costCase.sizes()) {
                    var name = ceiling.step() + (ceiling.counter().equals("work") ? "" : " " + ceiling.counter())
                            + " at most " + ceiling.limit(size) + "x " + ceiling.reference() + " at " + size;
                    var check = costCase.id() + "/" + ceiling.step() + (ceiling.counter().equals("work") ? "/ceiling/"
                            : "/ceiling-" + ceiling.counter() + "/") + ceiling.reference() + "/" + size;
                    ledger.plan(check);
                    tests.add(DynamicTest.dynamicTest(name, () -> ledger.run(check,
                            () -> judgeCeiling(measured.report(), ceiling, size))));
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
        var grown = report.grownMethods(step, sizes[from], step, sizes[to], allowed, counter);
        if (!grown.isEmpty()) {
            message.append("; methods whose work grew past the input:");
            for (var method : grown) {
                message.append("\n    ").append(method);
            }
        }
        throw new AssertionFailedError(message.toString());
    }

    /// The baselines of `per-unit-baseline.tsv`, by case, step and counter.
    private static final Map<String, String[]> BASELINES = loadBaselines();

    static {
        // each test JVM writes the figures it observed afresh
        try {
            Files.deleteIfExists(Path.of(System.getProperty("basedir", System.getProperty("user.dir")), "target",
                    "cost", "per-unit-observed.tsv"));
        } catch (IOException exception) {
            throw new java.io.UncheckedIOException(exception);
        }
    }

    private static Map<String, String[]> loadBaselines() {
        var result = new HashMap<String, String[]>();
        var resource = CostCheck.class.getResourceAsStream("per-unit-baseline.tsv");
        if (resource == null) {
            return result;
        }
        try (resource) {
            for (var line : new String(resource.readAllBytes(), StandardCharsets.UTF_8).lines().toList()) {
                if (line.isBlank() || line.startsWith("#")) {
                    continue;
                }
                var columns = line.split("\t");
                result.put(columns[0] + "/" + columns[1] + "/" + columns[2], columns);
            }
        } catch (IOException exception) {
            throw new java.io.UncheckedIOException(exception);
        }
        return result;
    }

    /// Compares the step's figure at the largest size with its baseline, records the figure in
    /// `target/cost/per-unit-observed.tsv`, and returns how they compare.
    static String judgeBaseline(Report report, CostCase costCase, String step, Counter counter) {
        var sizes = costCase.sizes();
        var size = sizes[sizes.length - 1];
        var figure = report.figure(step, size, counter);
        var units = report.units(size);
        var key = costCase.id() + "/" + step + "/" + counter.label;
        observe(costCase.id() + "\t" + step + "\t" + counter.label + "\t" + size + "\t" + figure + "\t" + units);
        var baseline = BASELINES.get(key);
        if (baseline == null) {
            skipUnapproved("no baseline: observed " + figure + " " + counter.unit + " for " + units + " units at "
                    + size);
        }
        // columns: case, step, counter, size, figure, units, status, gate, source
        if (!baseline[7].equals("all") && !baseline[7].equals(PLATFORM)) {
            // a row whose figure depends on the OS is compared only where it was measured, not a missing judge here
            throw new TestAbortedException("the baseline is gated on " + baseline[7] + ", this JVM runs on " + PLATFORM
                    + ": observed " + figure + " " + counter.unit + " for " + units + " units at " + size);
        }
        var expected = Long.parseLong(baseline[4]);
        var expectedUnits = Long.parseLong(baseline[5]);
        var comparison = String.format(Locale.ROOT, "observed %d %s for %d units at %d (%.3f per unit), baseline %d "
                        + "for %d (%.3f per unit), %+.2f%%", figure, counter.unit, units, size, (double) figure / units,
                expected, expectedUnits, (double) expected / expectedUnits,
                expected == 0 ? 0 : 100.0 * (figure - expected) / expected);
        if (!baseline[6].equals("approved")) {
            skipUnapproved("the baseline is " + baseline[6] + " and awaits the owner's approval: " + comparison);
        }
        if (Integer.parseInt(baseline[3]) != size || expectedUnits != units || expected != figure) {
            throw new AssertionFailedError(step + " " + counter.label + " per unit differs from its approved "
                    + "baseline: " + comparison);
        }
        return comparison;
    }

    /// Records one observed figure in `target/cost/per-unit-observed.tsv`.
    private static synchronized void observe(String line) {
        try {
            var directory = Path.of(System.getProperty("basedir", System.getProperty("user.dir")), "target", "cost");
            Files.createDirectories(directory);
            var file = directory.resolve("per-unit-observed.tsv");
            if (!Files.exists(file)) {
                Files.writeString(file, "# case\tstep\tcounter\tsize\tfigure\tunits\n", StandardCharsets.UTF_8);
            }
            Files.writeString(file, line + "\n", StandardCharsets.UTF_8, java.nio.file.StandardOpenOption.APPEND);
        } catch (IOException exception) {
            throw new java.io.UncheckedIOException(exception);
        }
    }

    /// The platform of this JVM as a gate of `per-unit-baseline.tsv` names it, `<os>-<arch>` in lower case
    /// (`linux-amd64`, `windows-amd64`, `linux-aarch64`, `mac os x-aarch64`).
    static final String PLATFORM = (System.getProperty("os.name") + "-" + System.getProperty("os.arch"))
            .toLowerCase(Locale.ROOT);

    /// Ends a per-unit check whose baseline is missing or not approved: until the owner approves a figure there is
    /// nothing to meet, so it is a skip locally and, under `parley.harness.strict` (the CI test jobs), a failure, an
    /// outside judge that is missing; either way the message says how the run compares with the proposal.
    private static void skipUnapproved(String reason) {
        if (Boolean.getBoolean("parley.harness.strict")) {
            throw new AssertionFailedError(reason);
        }
        throw new TestAbortedException(reason);
    }

    /// Fails unless the work of the ceiling's step at `size` is at most its factor times the work of its reference
    /// step at the same size, and returns the ratio.
    static String judgeCeiling(Report report, CostCase.Ceiling ceiling, int size) {
        var counter = ceiling.counter().equals("work") ? Counter.WORK : Counter.ALLOCATION;
        var hostile = report.figure(ceiling.step(), size, counter);
        var ordinary = report.figure(ceiling.reference(), size, counter);
        if (ordinary <= 0) {
            throw new Rejected("no " + counter.label + " counted for " + ceiling.reference() + " at " + size);
        }
        var ratio = (double) hostile / ordinary;
        var limit = ceiling.limit(size);
        if (hostile <= limit * ordinary) {
            return String.format(Locale.ROOT, "%.2fx %s, at most %.2fx (%d to %d %s)", ratio,
                    ceiling.reference(), limit, ordinary, hostile, counter.unit);
        }
        var message = new StringBuilder(String.format(Locale.ROOT,
                "%s %s at size %d is %.2fx that of %s (%d to %d %s), more than %.2fx (%s)", ceiling.step(),
                counter.label, size, ratio, ceiling.reference(), ordinary, hostile, counter.unit, limit,
                ceiling.source()));
        // allocation is not counted per method: the busiest methods by work are listed for it too
        var grown = report.grownMethods(ceiling.reference(), size, ceiling.step(), size, limit, Counter.WORK);
        if (!grown.isEmpty()) {
            message.append("; methods busier than the ordinary step allows:");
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
        Process process = null;
        try {
            process = new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(output.toFile()).start();
            if (!process.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                destroy(process);
                throw new Rejected("did not finish: the measuring JVM ran past " + TIMEOUT_SECONDS
                        + " seconds and was destroyed; its output: " + tail(Files.readString(output,
                        StandardCharsets.UTF_8)));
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
            // an interrupt (the test's own budget) or any other failure leaves no measuring JVM behind; the output
            // file can only be deleted once the JVM that writes it is gone
            if (process != null && process.isAlive()) {
                destroy(process);
            }
            Files.deleteIfExists(output);
        }
    }

    /// Destroys a measuring JVM and waits for it to end, even when the calling thread is interrupted, whose
    /// interrupt is kept.
    private static void destroy(Process process) {
        process.destroyForcibly();
        var interrupted = Thread.interrupted();
        try {
            while (true) {
                try {
                    process.waitFor();
                    return;
                } catch (InterruptedException exception) {
                    interrupted = true;
                }
            }
        } finally {
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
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
                  Map<String, Map<String, Long>> methods, Map<String, Map<String, Long>> jdkMethods,
                  Map<String, Map<String, Long>> bulkMethods, int instrumented) {
        /// {@return the report in `text`, rejected unless it holds exactly the steps and sizes `costCase` plans}
        static Report parse(CostCase costCase, String text) {
            var units = new HashMap<Integer, Long>();
            var figures = new HashMap<String, long[]>();
            var methods = new HashMap<String, Map<String, Long>>();
            var jdkMethods = new HashMap<String, Map<String, Long>>();
            var bulkMethods = new HashMap<String, Map<String, Long>>();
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
                        var rest = parts[4].split(" ");
                        if (rest.length != 3) {
                            throw new Rejected("a step line without its four figures: " + line);
                        }
                        figures.put(parts[1] + " " + size, new long[]{Long.parseLong(parts[3]),
                                Long.parseLong(rest[0]), Long.parseLong(rest[1]), Long.parseLong(rest[2])});
                    }
                    case "METHOD" -> methods.computeIfAbsent(parts[1] + " " + parts[2], ignored -> new HashMap<>())
                            .put(parts[4], Long.parseLong(parts[3]));
                    case "JDKMETHOD" -> jdkMethods.computeIfAbsent(parts[1] + " " + parts[2],
                            ignored -> new HashMap<>()).put(parts[4], Long.parseLong(parts[3]));
                    case "BULKMETHOD" -> bulkMethods.computeIfAbsent(parts[1] + " " + parts[2],
                            ignored -> new HashMap<>()).put(parts[4], Long.parseLong(parts[3]));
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
            for (var ceiling : costCase.ceilings()) {
                if (!costCase.steps().contains(ceiling.reference()) || !costCase.steps().contains(ceiling.step())) {
                    throw new Rejected("a ceiling names a step the case does not plan: " + ceiling);
                }
            }
            return new Report(units, figures, methods, jdkMethods, bulkMethods, instrumented);
        }

        long units(int size) {
            return units.get(size);
        }

        long figure(String step, int size, Counter counter) {
            return figures.get(step + " " + size)[counter.ordinal()];
        }

        /// {@return the busiest methods of `step` at `to` whose `counter` figure grew more than `allowed` from that of
        /// `fromStep` at `from`, with their figures; allocation, not counted per method, lists the work}
        List<String> grownMethods(String fromStep, int from, String step, int to, double allowed, Counter counter) {
            var table = counter == Counter.JDK_WORK ? jdkMethods : counter == Counter.JDK_BULK ? bulkMethods : methods;
            var before = table.getOrDefault(fromStep + " " + from, Map.of());
            var after = table.getOrDefault(step + " " + to, Map.of());
            var grown = new ArrayList<String>();
            after.entrySet().stream().sorted(Map.Entry.<String, Long>comparingByValue().reversed()).forEach(entry -> {
                var earlier = before.get(entry.getKey());
                if (earlier == null || entry.getValue() > allowed * earlier) {
                    grown.add(entry.getKey() + ": " + (earlier == null ? "not among the busiest" : earlier) + " -> "
                            + entry.getValue() + " " + (table == jdkMethods ? "JDK steps"
                            : table == bulkMethods ? "JDK bulk steps" : "ticks"));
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
