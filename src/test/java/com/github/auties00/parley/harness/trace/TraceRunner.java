package com.github.auties00.parley.harness.trace;

import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.lang.management.ThreadInfo;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/// Runs one scenario of a subject on a trace and reports what it did.
///
/// The run happens on a thread of its own inside the scenario's [TraceRandom] scope, so every thread the run creates
/// draws Parley's randomness from the scenario's seed. The caller waits for it at most the budget, in real time: a
/// run still going then is a `watchdog.hang` failure, or `watchdog.deadlock` when the JVM finds deadlocked threads
/// within a second, as the hang watchdog of the suite would report it, with a dump of every thread written to
/// `target/trace/dumps`; the message names where the deadlocked threads wait, or, for a hang, the threads that wait for
/// a lock another thread holds, so a known-failure row can name the symptom without the dump. The hung thread is
/// interrupted and left behind. Deadlocked threads found after a run that ended are a failure too.
///
/// Left-behind threads pile up in the test JVM, so they are capped: while [#MAX_LEFT_BEHIND] of them are still alive, a
/// run does not start and fails at once as `watchdog.left-behind`, naming them. Every scenario then still gets a
/// verdict its campaign counts, instead of a JVM that runs out of threads or memory before it writes its account.
///
/// A run is: [TraceSubject#start(TraceContext)], then for each step [TraceSubject.Run#apply(int, int)] and
/// [TraceContext#advance(Duration)] by the step's advance, then [TraceSubject.Run#check()], then the receivers'
/// exceptions ([TraceDatagramPair#receiverFailures()]) as `trace.receiver-threw`; the run and the context are closed
/// whatever happened.
public final class TraceRunner {
    /// The real time a run may take before it is a hang: `parley.trace.budgetSeconds`, 60 by default.
    public static final Duration DEFAULT_BUDGET = Duration.ofSeconds(Long.getLong("parley.trace.budgetSeconds", 60));

    /// The most run threads a hang may leave alive before no run starts: `parley.trace.maxLeftBehind`, 10 by default,
    /// a fifth of a campaign's 50 scenarios.
    static final int MAX_LEFT_BEHIND = Integer.getInteger("parley.trace.maxLeftBehind", 10);

    private static final AtomicInteger RUNS = new AtomicInteger();

    /// The run threads hangs left behind, alive or not; guarded by itself.
    private static final List<Thread> LEFT_BEHIND = new ArrayList<>();

    private TraceRunner() {
        throw new AssertionError("TraceRunner cannot be instantiated");
    }

    /// Runs a scenario within [#DEFAULT_BUDGET].
    ///
    /// @param subject  the subject
    /// @param scenario the scenario
    /// @return what the run did
    /// @throws InterruptedException if the caller is interrupted while it waits
    public static TraceResult run(TraceSubject subject, Scenario scenario) throws InterruptedException {
        return run(subject, scenario, DEFAULT_BUDGET);
    }

    /// Runs a scenario.
    ///
    /// @param subject  the subject
    /// @param scenario the scenario
    /// @param budget   the real time the run may take
    /// @return what the run did
    /// @throws InterruptedException if the caller is interrupted while it waits
    public static TraceResult run(TraceSubject subject, Scenario scenario, Duration budget)
            throws InterruptedException {
        var seeded = TraceRandom.install();
        var alive = leftBehind();
        if (alive.size() >= MAX_LEFT_BEHIND) {
            var failure = new TraceFailure("watchdog.left-behind", "not run: " + alive.size() + " runs that hung "
                    + "earlier are still alive (" + alive + "), the most a JVM keeps (parley.trace.maxLeftBehind)",
                    null);
            return new TraceResult(scenario, Optional.of(failure), new TraceLog(() -> 0), seeded, 0, 0);
        }
        var before = deadlocked();
        var waitingBefore = java.util.Arrays.stream(lockWaiters(java.util.Set.of())).boxed()
                .collect(java.util.stream.Collectors.toSet());
        var context = new AtomicReference<TraceContext>();
        var failure = new AtomicReference<TraceFailure>();
        var thread = Thread.ofPlatform().daemon().name("trace-" + subject.name() + "-" + RUNS.incrementAndGet())
                .unstarted(() -> body(subject, scenario, context, failure));
        thread.start();
        thread.join(budget);
        if (thread.isAlive()) {
            var deadlocked = newlyDeadlocked(before);
            // a cycle that closes as the budget ends, under a load that kept its threads busy until then, is found a
            // moment later: look again for a second before calling the run a hang
            for (var look = 0; deadlocked == null && look < 10; look++) {
                Thread.sleep(100);
                deadlocked = newlyDeadlocked(before);
            }
            var waiting = deadlocked == null ? lockWaiters(waitingBefore) : null;
            var dump = dump(subject.name());
            var check = deadlocked == null ? "watchdog.hang" : "watchdog.deadlock";
            failure.compareAndSet(null, new TraceFailure(check, "the run did not end within " + budget.toSeconds()
                    + " s of real time" + (deadlocked != null ? ", " + deadlocked.length + " threads deadlocked"
                    + waitSites(deadlocked) : waiting.length == 0 ? "" : ", " + waiting.length + " threads waiting"
                    + " on locks other threads hold" + waitSites(waiting))
                    + "; thread dump " + dump, null));
            thread.interrupt();
            thread.join(Duration.ofSeconds(2));
            if (thread.isAlive()) {
                synchronized (LEFT_BEHIND) {
                    LEFT_BEHIND.add(thread);
                }
            }
        } else if (failure.get() == null) {
            var deadlocked = newlyDeadlocked(before);
            if (deadlocked != null) {
                failure.set(new TraceFailure("watchdog.deadlock", deadlocked.length
                        + " threads deadlocked after the run" + waitSites(deadlocked) + "; thread dump "
                        + dump(subject.name()), null));
            }
        }
        var ran = context.get();
        var log = ran == null ? new TraceLog(() -> 0) : ran.log();
        return new TraceResult(scenario, Optional.ofNullable(failure.get()), log, seeded,
                ran == null ? 0 : ran.unsettledWaits(), ran == null ? 0 : ran.scheduler().nanos());
    }

    /// {@return the names of the run threads hangs left behind that are still alive}; the ended ones are forgotten
    static List<String> leftBehind() {
        synchronized (LEFT_BEHIND) {
            LEFT_BEHIND.removeIf(thread -> !thread.isAlive());
            return LEFT_BEHIND.stream().map(Thread::getName).toList();
        }
    }

    /// {@return whether a failure is the watchdog's: a run that hung or deadlocked, or one not started because of them}
    ///
    /// @param failure the failure
    public static boolean isWatchdog(TraceFailure failure) {
        return failure.check().startsWith("watchdog.");
    }

    /// {@return the ids of the threads deadlocked now}
    private static java.util.Set<Long> deadlocked() {
        var ids = ManagementFactory.getThreadMXBean().findDeadlockedThreads();
        var set = new java.util.HashSet<Long>();
        if (ids != null) {
            for (var id : ids) {
                set.add(id);
            }
        }
        return set;
    }

    /// {@return the threads deadlocked now and not before the run, or `null` when there are none}: a deadlock another
    /// test left behind is not this run's
    private static long[] newlyDeadlocked(java.util.Set<Long> before) {
        var now = deadlocked();
        now.removeAll(before);
        return now.isEmpty() ? null : now.stream().mapToLong(Long::longValue).toArray();
    }

    private static void body(TraceSubject subject, Scenario scenario, AtomicReference<TraceContext> holder,
                             AtomicReference<TraceFailure> failure) {
        try (var _ = TraceRandom.enter(scenario.seed()); var context = new TraceContext(scenario)) {
            holder.set(context);
            try {
                var run = subject.start(context);
                try {
                    for (var step : scenario.steps()) {
                        context.log().record("step", subject.operations().get(step.operation()) + " "
                                + step.argument() + " " + step.advanceMillis() + "ms");
                        run.apply(step.operation(), step.argument());
                        context.advance(Duration.ofMillis(step.advanceMillis()));
                    }
                    run.check();
                } finally {
                    run.close();
                }
                var thrown = context.receiverFailures();
                if (!thrown.isEmpty()) {
                    var first = thrown.getFirst();
                    failure.compareAndSet(null, new TraceFailure("trace.receiver-threw", thrown.size()
                            + " receiver calls threw, the first: " + first, first));
                }
            } catch (Throwable thrown) {
                failure.compareAndSet(null, TraceFailure.of(thrown));
            }
        } catch (Throwable thrown) {
            failure.compareAndSet(null, TraceFailure.of(thrown));
        }
    }

    /// {@return the threads that wait in Parley's main code for a lock another thread holds, but those of
    /// `before`}: in a hang the JVM finds no cycle in, they say where the run is stuck
    private static long[] lockWaiters(java.util.Set<Long> before) {
        var ids = new java.util.ArrayList<Long>();
        for (var info : ManagementFactory.getThreadMXBean().dumpAllThreads(true, true)) {
            if (info.getLockOwnerId() < 0 || before.contains(info.getThreadId())) {
                continue;
            }
            for (var frame : info.getStackTrace()) {
                var name = frame.getClassName();
                if (name.startsWith("com.github.auties00.parley.")
                        && !name.startsWith("com.github.auties00.parley.harness.")) {
                    ids.add(info.getThreadId());
                    break;
                }
            }
        }
        return ids.stream().mapToLong(Long::longValue).toArray();
    }

    /// {@return where deadlocked threads wait: the first frame of Parley's main code in each one's stack, outside
    /// the harness, sorted and with a count, such as ` at DtlsConnection.onLowerPacket(DtlsConnection.java:1025) x2`},
    /// so a known-failure row can name the cycle exactly
    static String waitSites(long[] ids) {
        var sites = new java.util.TreeMap<String, Integer>();
        for (var info : ManagementFactory.getThreadMXBean().getThreadInfo(ids, Integer.MAX_VALUE)) {
            if (info == null) {
                continue;
            }
            for (var frame : info.getStackTrace()) {
                var name = frame.getClassName();
                if (name.startsWith("com.github.auties00.parley.")
                        && !name.startsWith("com.github.auties00.parley.harness.")) {
                    var simple = name.substring(name.lastIndexOf('.') + 1);
                    sites.merge(simple + "." + frame.getMethodName() + "(" + frame.getFileName() + ":"
                            + frame.getLineNumber() + ")", 1, Integer::sum);
                    break;
                }
            }
        }
        var text = new StringBuilder();
        sites.forEach((site, count) -> text.append(text.isEmpty() ? " at " : ", ").append(site).append(" x")
                .append(count));
        return text.toString();
    }

    /// {@return the file a dump of every thread was written to}
    private static Path dump(String label) {
        var text = new StringBuilder();
        for (var info : ManagementFactory.getThreadMXBean().dumpAllThreads(true, true)) {
            text.append(describe(info)).append('\n');
        }
        try {
            var directory = Path.of(System.getProperty("parley.trace.dir", "target/trace"), "dumps");
            Files.createDirectories(directory);
            var file = directory.resolve(label + "-" + System.currentTimeMillis() + ".txt");
            Files.writeString(file, text, StandardCharsets.UTF_8);
            return file;
        } catch (IOException exception) {
            return Path.of("(not written: " + exception + ")");
        }
    }

    /// {@return a thread's state, the lock it waits for and its whole stack}
    private static String describe(ThreadInfo info) {
        var text = new StringBuilder("\"").append(info.getThreadName()).append("\" ").append(info.getThreadState());
        if (info.getLockName() != null) {
            text.append(" on ").append(info.getLockName());
        }
        if (info.getLockOwnerName() != null) {
            text.append(" owned by \"").append(info.getLockOwnerName()).append('"');
        }
        text.append('\n');
        for (var frame : info.getStackTrace()) {
            text.append("    at ").append(frame).append('\n');
        }
        return text.toString();
    }
}
