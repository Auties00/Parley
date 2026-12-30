package com.github.auties00.parley.harness.watchdog;

import com.github.auties00.parley.harness.watchdog.lock.LockOrder;
import com.github.auties00.parley.harness.watchdog.lock.LockOrderAgent;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.extension.AfterAllCallback;
import org.junit.jupiter.api.extension.AfterEachCallback;
import org.junit.jupiter.api.extension.BeforeAllCallback;
import org.junit.jupiter.api.extension.BeforeEachCallback;
import org.junit.jupiter.api.extension.DynamicTestInvocationContext;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.junit.jupiter.api.extension.InvocationInterceptor;
import org.junit.jupiter.api.extension.LifecycleMethodExecutionExceptionHandler;
import org.junit.jupiter.api.extension.TestExecutionExceptionHandler;
import org.opentest4j.AssertionFailedError;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeoutException;
import java.util.regex.Pattern;

/// The JUnit side of the hang watchdog, registered for every test class through
/// `META-INF/services/org.junit.jupiter.api.extension.Extension` and
/// `junit.jupiter.extensions.autodetection.enabled` in `junit-platform.properties`.
///
/// - Every test has a budget: its `@Timeout`, or the default of `junit-platform.properties`, and JUnit runs it on a
///   thread of its own (`SEPARATE_THREAD`), so a test past its budget fails from another thread even when its own
///   thread is blocked for good on a monitor or a lock, which no interrupt ends. Dynamic tests, which JUnit times
///   out never, get the default budget here.
/// - A test that times out fails with a thread dump taken when the timeout fired, plus the one [HangWatchdog] took
///   shortly before, both under `target/thread-dumps`, named in the failure.
/// - A test during which the watchdog found a deadlock, or [LockOrder] a lock order inversion between two of
///   Parley's locks, fails, even if its own assertions passed: neither can be right. Something found between two tests
///   fails the next check, the end of the next test or of the class, and names the threads involved.
/// - A class fails when it leaves a thread waiting forever in Parley's main code ([StrandedThreads]): created during
///   the class, still `WAITING` without a timeout or `BLOCKED` at the same frame a second after the class ended. The
///   failure carries a thread dump. A deadlock search cannot see such a thread, a lost wakeup for example, since it
///   waits for no thread in particular.
///
/// The extension checks itself, so a run that checked nothing cannot look clean: a class fails when the lock-order
/// checker could not be installed, and a check fails while the watchdog thread is dead or cannot scan a dump, and when
/// a class of Parley could not be rewritten.
public final class WatchdogExtension implements BeforeAllCallback, AfterAllCallback, BeforeEachCallback,
        AfterEachCallback, TestExecutionExceptionHandler, LifecycleMethodExecutionExceptionHandler,
        InvocationInterceptor {
    private static final Pattern DURATION = Pattern.compile("(?i)\\s*(\\d+)\\s*(ns|μs|us|ms|s|m|h|d)?\\s*");
    private static final Object MARKS = new Object();
    private static long deadlockMark;
    private static long violationMark;
    private static int rewriteFailureMark;
    private static boolean summaryHooked;

    /// The report a timeout failure carries as a suppressed exception: where its thread dumps are.
    static final class HangReport extends RuntimeException {
        HangReport(String message) {
            super(message, null, false, false);
        }
    }

    private static final ExtensionContext.Namespace NAMESPACE = ExtensionContext.Namespace.create(
            WatchdogExtension.class);

    @Override
    public void beforeAll(ExtensionContext context) {
        context.getStore(NAMESPACE).put("threadMark", StrandedThreads.mark());
        LockOrder.newScope();
        var status = LockOrderAgent.install();
        if (status.enabled() && status.failure() != null) {
            throw new AssertionError(status.failure());
        }
        var watchdog = HangWatchdog.instance();
        if (!watchdog.isAlive()) {
            throw new AssertionError("the hang watchdog thread is not running");
        }
        hookSummary();
    }

    @Override
    public void beforeEach(ExtensionContext context) {
        HangWatchdog.instance().testStarted(label(context), budget(context).orElse(null));
    }

    @Override
    public void afterEach(ExtensionContext context) throws IOException {
        var nearTimeout = HangWatchdog.instance().testFinished();
        if (nearTimeout != null && context.getExecutionException().isEmpty()) {
            ThreadDumps.delete(nearTimeout);
        }
        check("during or before " + context.getDisplayName(), false);
    }

    @Override
    public void afterAll(ExtensionContext context) throws IOException, InterruptedException {
        // both checks run and neither hides the other: a class that strands threads fails with them, and what the
        // lock-order checker found rides along, suppressed
        AssertionError found = null;
        try {
            check("in " + context.getDisplayName(), true);
        } catch (AssertionError failure) {
            found = failure;
        }
        try {
            checkStranded(context);
        } catch (AssertionError stranded) {
            if (found != null) {
                stranded.addSuppressed(found);
            }
            throw stranded;
        }
        if (found != null) {
            throw found;
        }
    }

    /// Fails with the threads the class of `context` left waiting forever, or busy, in Parley.
    private static void checkStranded(ExtensionContext context) throws IOException, InterruptedException {
        var mark = context.getStore(NAMESPACE).get("threadMark", Long.class);
        if (mark == null || !StrandedThreads.enabled()) {
            return;
        }
        var stranded = StrandedThreads.since(mark);
        if (stranded.isEmpty()) {
            return;
        }
        var busy = stranded.stream().filter(thread -> !thread.thread().state().equals("WAITING")
                && !thread.thread().state().equals("BLOCKED")).count();
        var message = new StringBuilder(context.getDisplayName()).append(" left ").append(stranded.size())
                .append(busy == 0 ? " thread(s) waiting forever in Parley, " : " thread(s) waiting forever or busy"
                        + " in Parley (" + busy + " busy), ").append(StrandedThreads.GRACE_MILLIS)
                .append(" ms after it ended");
        try {
            var dump = ThreadDumps.write(label(context) + "-stranded", message.toString());
            message.append(" (dump: ").append(dump.analysis()).append(')');
        } catch (IOException | RuntimeException exception) {
            message.append(" (no thread dump could be written: ").append(exception).append(')');
        }
        message.append(":\n");
        for (var thread : stranded) {
            message.append(thread.describe());
        }
        throw new AssertionError(message.toString());
    }

    @Override
    public void handleTestExecutionException(ExtensionContext context, Throwable throwable) throws Throwable {
        throw annotate(context, throwable);
    }

    @Override
    public void handleBeforeAllMethodExecutionException(ExtensionContext context, Throwable throwable)
            throws Throwable {
        throw annotate(context, throwable);
    }

    @Override
    public void handleBeforeEachMethodExecutionException(ExtensionContext context, Throwable throwable)
            throws Throwable {
        throw annotate(context, throwable);
    }

    @Override
    public void handleAfterEachMethodExecutionException(ExtensionContext context, Throwable throwable)
            throws Throwable {
        throw annotate(context, throwable);
    }

    @Override
    public void handleAfterAllMethodExecutionException(ExtensionContext context, Throwable throwable)
            throws Throwable {
        throw annotate(context, throwable);
    }

    @Override
    public void interceptDynamicTest(Invocation<Void> invocation, DynamicTestInvocationContext invocationContext,
                                     ExtensionContext context) throws Throwable {
        var budget = defaultBudget(context, "junit.jupiter.execution.timeout.testable.method.default");
        if (budget.isEmpty()) {
            invocation.proceed();
            return;
        }
        try {
            Assertions.<Void, TimeoutException>assertTimeoutPreemptively(budget.get(), () -> {
                invocation.proceed();
                return null;
            }, () -> context.getDisplayName(), (timeout, message, cause) -> {
                var failure = new TimeoutException(message.get() + " timed out after " + timeout);
                failure.initCause(cause);
                return failure;
            });
        } catch (TimeoutException exception) {
            throw annotate(context, exception);
        }
    }

    /// The waits without a limit and the blocking listeners called under a lock that the tests of the running class
    /// raised, reported when the class ends: each is reported once per class, whichever of its tests reached it first,
    /// so the class, not that test, is what fails.
    private static final List<LockOrder.Violation> HELD = new java.util.ArrayList<>();

    /// Fails with every deadlock and lock order inversion found since the last check, and at the end of a class
    /// (`classEnd`) with the waits and listener calls under a lock its tests raised.
    private static void check(String where, boolean classEnd) {
        List<HangWatchdog.Deadlock> deadlocks;
        List<LockOrder.Violation> violations;
        synchronized (MARKS) {
            deadlocks = HangWatchdog.instance().deadlocksSince(deadlockMark);
            var found = LockOrder.violationsSince(violationMark);
            deadlockMark += deadlocks.size();
            violationMark += found.size();
            violations = new java.util.ArrayList<>();
            for (var violation : found) {
                if (violation.kind().equals("cycle")) {
                    violations.add(violation);
                } else {
                    HELD.add(violation);
                }
            }
            if (classEnd) {
                violations.addAll(HELD);
                HELD.clear();
            }
        }
        if (classEnd && !violations.isEmpty() && violations.stream().allMatch(v -> !v.kind().equals("cycle"))) {
            where = "in " + where.substring("in ".length());
        } else if (classEnd) {
            where = where + ", outside its test methods";
        }
        // a checker that stopped working fails too, so a run that checked nothing cannot pass
        var broken = new ArrayList<String>();
        var scanFailure = HangWatchdog.instance().scanFailure();
        if (scanFailure != null) {
            broken.add("the hang watchdog failed: " + scanFailure);
        }
        if (!HangWatchdog.instance().isAlive()) {
            broken.add("the hang watchdog thread is not running");
        }
        var rewriteFailures = LockOrderAgent.failures();
        synchronized (MARKS) {
            if (rewriteFailures.size() > rewriteFailureMark) {
                broken.add("the lock-order checker could not rewrite "
                        + rewriteFailures.subList(rewriteFailureMark, rewriteFailures.size()));
                rewriteFailureMark = rewriteFailures.size();
            }
        }
        if (deadlocks.isEmpty() && violations.isEmpty() && broken.isEmpty()) {
            return;
        }
        var message = new StringBuilder();
        for (var problem : broken) {
            message.append(problem).append('\n');
        }
        for (var deadlock : deadlocks) {
            message.append("the hang watchdog found a deadlock ").append(where).append(" (dump: ")
                    .append(deadlock.dump()).append("):\n").append(deadlock.description());
        }
        // the first few in full; the same inversion repeats once per pair of instances
        for (var violation : violations.subList(0, Math.min(violations.size(), 3))) {
            message.append("the lock-order checker found ").append(violation.what()).append(' ').append(where)
                    .append(": ").append(violation.description());
        }
        if (violations.size() > 3) {
            message.append("and ").append(violations.size() - 3).append(" more cycles:\n");
            for (var violation : violations.subList(3, violations.size())) {
                message.append("  ").append(violation.key()).append('\n');
            }
        }
        throw new AssertionError(message.toString());
    }

    /// {@return `throwable`, with the thread dumps attached if it is a timeout}
    private static Throwable annotate(ExtensionContext context, Throwable throwable) {
        if (!isTimeout(throwable)) {
            return throwable;
        }
        for (var suppressed : throwable.getSuppressed()) {
            if (suppressed instanceof HangReport) {
                return throwable;
            }
        }
        var report = new StringBuilder();
        try {
            var dump = ThreadDumps.write(label(context) + "-timeout", context.getDisplayName()
                    + " passed its budget: " + throwable);
            report.append("thread dump when the timeout fired: ").append(dump.analysis());
            var before = HangWatchdog.instance().nearTimeoutDump();
            if (before != null) {
                report.append("\nthread dump shortly before it: ").append(before);
            }
            report.append("\nwait-for cycles when the timeout fired: ").append(dump.cycles().size());
            for (var cycle : dump.cycles()) {
                report.append('\n').append(cycle.describe());
            }
        } catch (IOException | RuntimeException exception) {
            report.append("no thread dump could be written: ").append(exception);
        }
        throwable.addSuppressed(new HangReport(report.toString()));
        return throwable;
    }

    /// {@return whether `throwable` is a JUnit timeout, of `@Timeout` or of `assertTimeoutPreemptively`}
    static boolean isTimeout(Throwable throwable) {
        return throwable instanceof TimeoutException
                || throwable instanceof AssertionFailedError failure && failure.getMessage() != null
                && failure.getMessage().contains("timed out after");
    }

    /// {@return the budget of the test of `context`: its `@Timeout`, of its method or its classes, or the default}
    static Optional<Duration> budget(ExtensionContext context) {
        var annotation = context.getTestMethod().map(method -> method.getAnnotation(Timeout.class)).orElse(null);
        for (var type = context.getTestClass().orElse(null); annotation == null && type != null;
             type = type.getEnclosingClass()) {
            annotation = type.getAnnotation(Timeout.class);
        }
        if (annotation != null) {
            return Optional.of(Duration.of(annotation.value(), annotation.unit().toChronoUnit()));
        }
        var template = context.getUniqueId().contains("test-template-invocation");
        return defaultBudget(context, template ? "junit.jupiter.execution.timeout.testtemplate.method.default"
                : "junit.jupiter.execution.timeout.testable.method.default");
    }

    private static Optional<Duration> defaultBudget(ExtensionContext context, String key) {
        return context.getConfigurationParameter(key)
                .or(() -> context.getConfigurationParameter("junit.jupiter.execution.timeout.default"))
                .map(WatchdogExtension::parse);
    }

    /// {@return a duration written as JUnit reads one: a number and an optional unit, seconds by default}
    static Duration parse(String text) {
        var matcher = DURATION.matcher(text);
        if (!matcher.matches()) {
            throw new IllegalArgumentException("not a JUnit duration: " + text);
        }
        var value = Long.parseLong(matcher.group(1));
        var unit = matcher.group(2) == null ? "s" : matcher.group(2).toLowerCase();
        return Duration.of(value, switch (unit) {
            case "ns" -> ChronoUnit.NANOS;
            case "μs", "us" -> ChronoUnit.MICROS;
            case "ms" -> ChronoUnit.MILLIS;
            case "s" -> ChronoUnit.SECONDS;
            case "m" -> ChronoUnit.MINUTES;
            case "h" -> ChronoUnit.HOURS;
            default -> ChronoUnit.DAYS;
        });
    }

    /// {@return a label for the dump files of the test of `context`}
    ///
    /// A dynamic test has no method of its own, so its label comes from its unique id: the class, the factory method
    /// and the position of each container and test, for example `CostLimitsTest-sdp()-1-1`.
    static String label(ExtensionContext context) {
        if (context.getUniqueId().contains("[dynamic-")) {
            return labelOf(context.getUniqueId());
        }
        var parts = new ArrayList<String>();
        context.getTestClass().ifPresent(type -> parts.add(type.getSimpleName()));
        context.getTestMethod().ifPresent(method -> parts.add(method.getName()));
        if (context.getUniqueId().contains("invocation")) {
            parts.add(context.getDisplayName());
        }
        return parts.isEmpty() ? labelOf(context.getUniqueId()) : String.join("-", parts);
    }

    /// {@return a label built from a JUnit unique id, `[engine:x]/[class:a.B]/[test-factory:m()]/[dynamic-test:#1]`}
    static String labelOf(String uniqueId) {
        var parts = new ArrayList<String>();
        var matcher = Pattern.compile("\\[([^:\\]]+):([^\\]]*)\\]").matcher(uniqueId);
        while (matcher.find()) {
            var kind = matcher.group(1);
            var value = matcher.group(2);
            if (kind.equals("engine")) {
                continue;
            }
            if (kind.equals("class") || kind.equals("nested-class")) {
                value = value.substring(value.lastIndexOf('.') + 1);
            } else if (value.startsWith("#")) {
                value = value.substring(1);
            }
            parts.add(value);
        }
        return parts.isEmpty() ? "unnamed" : String.join("-", parts);
    }

    /// Writes, when the JVM exits, what the checkers did: classes rewritten, acquisitions seen, distinct inversions
    /// with their counts, deadlocks and dump scans, under `target/lock-order`.
    private static synchronized void hookSummary() {
        if (summaryHooked) {
            return;
        }
        summaryHooked = true;
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            var status = LockOrderAgent.install();
            var summary = new StringBuilder();
            summary.append("lock-order checker: ").append(status.enabled() ? "enabled" : "disabled").append('\n');
            summary.append("failure: ").append(status.failure()).append('\n');
            summary.append("classes rewritten: ").append(LockOrderAgent.classesRewritten())
                    .append(" (").append(status.retransformed()).append(" loaded before the installation)\n");
            summary.append("sites rewritten: ").append(LockOrderAgent.sitesRewritten()).append('\n');
            summary.append("acquisitions seen: ").append(LockOrder.acquisitions()).append('\n');
            summary.append("lock orders recorded: ").append(LockOrder.edges()).append('\n');
            summary.append("cycle searches cut at the visit limit: ").append(LockOrder.truncatedSearches())
                    .append('\n');
            var search = LockOrder.searchNanos();
            summary.append("time searching for cycles: ").append(search[0] / 1_000_000).append(" ms, longest ")
                    .append(search[1] / 1_000_000).append(" ms\n");
            var occurrences = LockOrder.occurrences();
            summary.append("distinct inversions: ").append(occurrences.size()).append('\n');
            occurrences.forEach((key, count) -> summary.append("  ").append(count).append("x ").append(key)
                    .append('\n'));
            var watchdog = HangWatchdog.instance();
            summary.append("deadlocks found: ").append(watchdog.sequence()).append('\n');
            summary.append("thread dumps scanned: ").append(watchdog.scans()).append('\n');
            summary.append("last scan failure: ").append(watchdog.scanFailure()).append('\n');
            try {
                var stranded = StrandedThreads.all();
                summary.append("threads waiting forever in Parley at the end of the run: ").append(stranded.size())
                        .append('\n');
                for (var thread : stranded) {
                    summary.append(thread.describe());
                }
            } catch (IOException | RuntimeException exception) {
                summary.append("threads waiting forever in Parley at the end of the run: unknown, ")
                        .append(exception).append('\n');
            }
            try {
                var directory = Path.of(System.getProperty("basedir", System.getProperty("user.dir")), "target",
                        "lock-order");
                Files.createDirectories(directory);
                Files.writeString(directory.resolve("summary-" + ProcessHandle.current().pid() + ".txt"), summary);
            } catch (IOException exception) {
                System.err.println("[parley-hang-watchdog] could not write the summary: " + exception);
            }
        }, "parley-watchdog-summary"));
    }
}
