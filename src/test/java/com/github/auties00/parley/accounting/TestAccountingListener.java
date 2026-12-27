package com.github.auties00.parley.accounting;

import org.junit.platform.engine.TestExecutionResult;
import org.junit.platform.engine.TestSource;
import org.junit.platform.engine.support.descriptor.ClassSource;
import org.junit.platform.engine.support.descriptor.MethodSource;
import org.junit.platform.launcher.TestExecutionListener;
import org.junit.platform.launcher.TestIdentifier;
import org.junit.platform.launcher.TestPlan;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.List;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/// Writes the fate of every test a launcher planned, so a build can prove that the totals add up: every planned test
/// ran, was skipped, or was blocked by its container, and nothing else.
///
/// The surefire reports say what ran; they cannot say what was planned and never reported (a JVM that died, a class
/// whose container failed before its tests started). This listener, registered for every launcher through the
/// service file next to it, keeps its own record of the plan: at the start of a test plan it writes a `.started` file
/// with the number of planned tests, and at its end a `.tsv` file with one row per test and then renames the start
/// file away. A `.started` file left behind is a session that never ended. `.github/scripts/test-accounting.py`
/// reads both.
///
/// Each row holds, tab-separated: the unique id, the top-level class, the test class and the reporting name as
/// surefire's reports name them, `static` or `dynamic`, the outcome (`passed`, `failed`, `aborted` for an assumption
/// that did not hold, its own or its
/// container's, `skipped` for a disabled test or one under a disabled container, `blocked` for a test that never
/// started because its container failed, `not-run` for a test the launcher never reported at all), the duration in
/// milliseconds (`-1` when it never started) and the reason, the first line of the exception or of the skip reason.
/// A container that failed or aborted gets a row of its own, of kind `container`, which surefire reports as a test
/// case with an empty name when it failed and leaves out with its tests when it aborted.
///
/// The directory is the system property `parley.test.accounting`, `target/test-accounting` by default;
/// `parley.test.accounting=off` turns the listener off.
public final class TestAccountingListener implements TestExecutionListener {
    /// The system property that names the output directory, or `off`.
    public static final String DIRECTORY_PROPERTY = "parley.test.accounting";

    /// The output directory when the property is not set, relative to the working directory of the test JVM (the
    /// project directory under surefire).
    private static final String DEFAULT_DIRECTORY = "target/test-accounting";

    /// Distinguishes the sessions of one JVM.
    private static final AtomicLong SESSIONS = new AtomicLong();

    private final Path directory;
    private final Object lock = new Object();
    private TestPlan plan;
    private Path started;
    private Path output;
    private final Map<String, Row> rows = new LinkedHashMap<>();

    /// Creates a listener that writes under the directory the system property names.
    public TestAccountingListener() {
        this(directoryFromProperty());
    }

    /// Creates a listener that writes under `directory`, or writes nothing when it is `null`.
    public TestAccountingListener(Path directory) {
        this.directory = directory;
    }

    private static Path directoryFromProperty() {
        var value = System.getProperty(DIRECTORY_PROPERTY, DEFAULT_DIRECTORY);
        return value.equals("off") ? null : Path.of(value);
    }

    @Override
    public void testPlanExecutionStarted(TestPlan testPlan) {
        synchronized (lock) {
            plan = testPlan;
            rows.clear();
            for (var root : testPlan.getRoots()) {
                for (var descendant : testPlan.getDescendants(root)) {
                    if (descendant.isTest()) {
                        rows.put(descendant.getUniqueId(), new Row(descendant, "static", testPlan));
                    }
                }
            }
            if (directory == null) {
                return;
            }
            var name = "session-" + ProcessHandle.current().pid() + "-" + ManagementFactory.getRuntimeMXBean().getStartTime()
                    + "-" + SESSIONS.incrementAndGet();
            started = directory.resolve(name + ".started");
            output = directory.resolve(name + ".tsv");
            write(started, "planned\t" + rows.size() + "\n");
        }
    }

    @Override
    public void dynamicTestRegistered(TestIdentifier testIdentifier) {
        if (testIdentifier.isTest()) {
            synchronized (lock) {
                rows.putIfAbsent(testIdentifier.getUniqueId(), new Row(testIdentifier, "dynamic", plan));
            }
        }
    }

    @Override
    public void executionSkipped(TestIdentifier testIdentifier, String reason) {
        synchronized (lock) {
            mark(testIdentifier, "skipped", reason);
            if (plan != null) {
                for (var descendant : plan.getDescendants(testIdentifier)) {
                    mark(descendant, "skipped", reason);
                }
            }
        }
    }

    @Override
    public void executionStarted(TestIdentifier testIdentifier) {
        if (testIdentifier.isTest()) {
            synchronized (lock) {
                var row = rows.get(testIdentifier.getUniqueId());
                if (row != null) {
                    row.startNanos = System.nanoTime();
                }
            }
        }
    }

    @Override
    public void executionFinished(TestIdentifier testIdentifier, TestExecutionResult result) {
        synchronized (lock) {
            var outcome = switch (result.getStatus()) {
                case SUCCESSFUL -> "passed";
                case FAILED -> "failed";
                case ABORTED -> "aborted";
            };
            var reason = result.getThrowable().map(TestAccountingListener::describe).orElse("");
            if (testIdentifier.isTest()) {
                var row = rows.get(testIdentifier.getUniqueId());
                if (row != null) {
                    row.outcome = outcome;
                    row.reason = reason;
                    if (row.startNanos >= 0) {
                        row.millis = (System.nanoTime() - row.startNanos) / 1_000_000;
                    }
                }
            }
            if (!testIdentifier.isTest() && result.getStatus() != TestExecutionResult.Status.SUCCESSFUL) {
                var container = new Row(testIdentifier, "container", plan);
                container.outcome = outcome;
                container.reason = reason;
                rows.put(testIdentifier.getUniqueId(), container);
                if (plan != null) {
                    // the tests under a container that failed or aborted before they started get no event of their
                    // own: a failed container blocks them, an aborted one is an assumption that held for none of them
                    var fate = result.getStatus() == TestExecutionResult.Status.ABORTED ? "aborted" : "blocked";
                    for (var descendant : plan.getDescendants(testIdentifier)) {
                        var row = rows.get(descendant.getUniqueId());
                        if (row != null && row.outcome == null && row.startNanos < 0) {
                            row.outcome = fate;
                            row.reason = outcome + " container " + testIdentifier.getDisplayName() + ": " + reason;
                        }
                    }
                }
            }
        }
    }

    @Override
    public void testPlanExecutionFinished(TestPlan testPlan) {
        synchronized (lock) {
            if (directory != null) {
                var text = new StringBuilder();
                for (var row : rows.values()) {
                    text.append(row.line()).append('\n');
                }
                write(output, text.toString());
                try {
                    Files.deleteIfExists(started);
                } catch (IOException exception) {
                    throw new UncheckedIOException(exception);
                }
            }
            plan = null;
        }
    }

    /// {@return the rows of the last test plan, in the order the plan listed them}
    public List<String> lines() {
        synchronized (lock) {
            var lines = new ArrayList<String>();
            for (var row : rows.values()) {
                lines.add(row.line());
            }
            return lines;
        }
    }

    private void mark(TestIdentifier identifier, String outcome, String reason) {
        if (!identifier.isTest()) {
            return;
        }
        var row = rows.get(identifier.getUniqueId());
        if (row != null && row.outcome == null) {
            row.outcome = outcome;
            row.reason = reason == null ? "" : reason;
        }
    }

    private static String describe(Throwable throwable) {
        var message = throwable.getMessage();
        return throwable.getClass().getName() + (message == null ? "" : ": " + message);
    }

    private static void write(Path path, String text) {
        try {
            Files.createDirectories(path.getParent());
            var temporary = path.resolveSibling(path.getFileName() + ".tmp");
            Files.writeString(temporary, text, StandardCharsets.UTF_8);
            Files.move(temporary, path, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException exception) {
            throw new UncheckedIOException(exception);
        }
    }

    /// {@return `text` on one line: tabs, carriage returns and line feeds replaced, cut at 500 characters}
    private static String clean(String text) {
        var first = text.replace('\t', ' ').replace("\r", "").replace('\n', ' ');
        return first.length() > 500 ? first.substring(0, 500) + "..." : first;
    }

    /// The record of one planned test.
    private static final class Row {
        private final String id;
        private final String topClass;
        private final String testClass;
        private final String name;
        private final String kind;
        private String outcome;
        private String reason = "";
        private long startNanos = -1;
        private long millis = -1;

        /// Names the test as surefire's reports do: a test whose source is neither a method nor a class (a dynamic
        /// test with a file or URI source) is reported under the display name of its parent, with its own display
        /// name, and every other test under its class and reporting name.
        private Row(TestIdentifier identifier, String kind, TestPlan plan) {
            this.id = identifier.getUniqueId();
            var source = identifier.getSource().orElse(null);
            var parent = source == null || source instanceof MethodSource || source instanceof ClassSource || plan == null
                    ? null : plan.getParent(identifier).orElse(null);
            if (parent != null) {
                this.testClass = parent.getDisplayName();
                this.name = identifier.getDisplayName();
            } else {
                this.testClass = testClass(source, identifier.getUniqueId());
                this.name = identifier.getLegacyReportingName();
            }
            var dollar = testClass.indexOf('$');
            this.topClass = dollar < 0 ? testClass : testClass.substring(0, dollar);
            this.kind = kind;
        }

        private static String testClass(TestSource source, String uniqueId) {
            if (source instanceof MethodSource method) {
                return method.getClassName();
            }
            if (source instanceof ClassSource type) {
                return type.getClassName();
            }
            // a dynamic test without a source of its own: the innermost class segment of its unique id
            var marker = "[class:";
            var nested = "[nested-class:";
            var start = uniqueId.indexOf(marker);
            if (start < 0) {
                return "";
            }
            var name = uniqueId.substring(start + marker.length(), uniqueId.indexOf(']', start));
            var at = start;
            while ((at = uniqueId.indexOf(nested, at + 1)) >= 0) {
                name += "$" + uniqueId.substring(at + nested.length(), uniqueId.indexOf(']', at));
            }
            return name;
        }

        private String line() {
            return String.join("\t", clean(id), testClass.isEmpty() ? "-" : topClass, testClass.isEmpty() ? "-" : testClass,
                    clean(name), kind, outcome == null ? "not-run" : outcome, Long.toString(millis), clean(reason));
        }
    }
}
