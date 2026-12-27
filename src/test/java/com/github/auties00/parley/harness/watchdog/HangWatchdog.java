package com.github.auties00.parley.harness.watchdog;

import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/// The JVM-wide hang watchdog of the test runs: one platform daemon thread that looks for deadlocks, dumps the threads
/// of a test about to pass its budget, and dumps them once more shortly before surefire kills the fork.
///
/// No thread of a test run may wait forever. The watchdog checks that from outside Parley, with the JDK's own view of
/// the threads:
/// - every second, `ThreadMXBean.findDeadlockedThreads`, which sees platform threads only;
/// - every `parley.watchdog.scanSeconds` (10 by default), the wait-for graph of a JSON thread dump ([WaitGraph]),
///   which sees virtual threads too, the default thread kind of a peer connection. A cycle counts once two
///   consecutive dumps show it, since one dump samples its threads one at a time.
///
/// Each deadlock is recorded once, with a dump, and [WatchdogExtension] fails the test during which it was found. The
/// threads stay blocked: nothing can end a thread blocked on a monitor or a lock, which is why JUnit's timeouts run
/// the tests on a thread of their own (`SEPARATE_THREAD`), so a hung test fails and the run goes on.
///
/// `parley.watchdog.forkDeadlineSeconds`, which the POM sets to surefire's `forkedProcessTimeoutInSeconds`, makes
/// the watchdog dump every thread a minute before that deadline (`parley.watchdog.forkDeadlineMarginSeconds`), and
/// halt the JVM with exit status [#FORK_DEADLINE_EXIT] ten seconds before it (`parley.watchdog.forkHaltMarginSeconds`).
/// The halt is the backstop: surefire's own timeout was seen to end a hung fork only once the test that hung passed its
/// budget, and a hang with no budget (a class initializer, the JVM's exit) has none. Surefire then reports a fork that
/// ended without saying goodbye, which fails the build and its accounting.
/// `parley.hang.burners` starts that many spinning platform threads, the CPU load under which the hang tests run.
final class HangWatchdog {
    /// A deadlock the watchdog found.
    ///
    /// @param sequence its number in this JVM, from 1
    /// @param description the threads, what each waits for and their stacks
    /// @param dump the analysis file of the dump taken when it was found, or `null` if it could not be written
    record Deadlock(long sequence, String description, Path dump) {
    }

    /// A test that is running, with the budget of its timeout.
    private record Running(String label, long startNanos, long budgetNanos) {
    }

    private static final HangWatchdog INSTANCE = new HangWatchdog();

    /// How often the watchdog wakes: the `findDeadlockedThreads` period.
    private static final long POLL_MILLIS = Long.getLong("parley.watchdog.pollMillis", 1000);

    /// How often a JSON dump is scanned for deadlocks of virtual threads.
    private static final long SCAN_NANOS = Duration.ofSeconds(Long.getLong("parley.watchdog.scanSeconds", 10)).toNanos();

    /// How long before surefire's fork timeout the last dump is written.
    private static final long FORK_DEADLINE_MARGIN_MILLIS = Long.getLong("parley.watchdog.forkDeadlineMarginSeconds",
            60) * 1000;

    /// How long before surefire's fork timeout the watchdog halts the JVM.
    private static final long FORK_HALT_MARGIN_MILLIS = Long.getLong("parley.watchdog.forkHaltMarginSeconds", 10)
            * 1000;

    /// The exit status of a JVM the watchdog halted at its fork deadline.
    static final int FORK_DEADLINE_EXIT = 86;

    private final Object lock = new Object();
    private final List<Deadlock> deadlocks = new ArrayList<>();
    private final Set<String> reported = new HashSet<>();
    private final Thread thread;
    private volatile Running running;
    private volatile Path nearTimeoutDump;
    private volatile boolean nearTimeoutDone;
    private Set<String> candidates = Set.of();
    private long lastScan = System.nanoTime();
    private boolean forkDeadlineDumped;
    private volatile String scanFailure;
    private volatile long scans;

    private HangWatchdog() {
        var burners = Integer.getInteger("parley.hang.burners", 0);
        for (var index = 0; index < burners; index++) {
            Thread.ofPlatform().daemon().name("parley-cpu-burner-" + index).priority(Thread.MIN_PRIORITY)
                    .start(HangWatchdog::burn);
        }
        thread = Thread.ofPlatform().daemon().name("parley-hang-watchdog").start(this::run);
    }

    /// {@return the watchdog of this JVM, started on first use}
    static HangWatchdog instance() {
        return INSTANCE;
    }

    /// Notes that a test started, so a dump is written if it nears `budget`.
    void testStarted(String label, Duration budget) {
        nearTimeoutDump = null;
        nearTimeoutDone = false;
        running = new Running(label, System.nanoTime(), budget == null ? Long.MAX_VALUE : budget.toNanos());
    }

    /// Notes that the running test ended, and returns the dump written as it neared its budget, or `null`.
    Path testFinished() {
        running = null;
        var dump = nearTimeoutDump;
        nearTimeoutDump = null;
        return dump;
    }

    /// {@return the dump written as the running test neared its budget, or `null`}
    Path nearTimeoutDump() {
        return nearTimeoutDump;
    }

    /// {@return the number of deadlocks found so far}
    long sequence() {
        synchronized (lock) {
            return deadlocks.size();
        }
    }

    /// {@return the deadlocks found after the first `sequence`}
    List<Deadlock> deadlocksSince(long sequence) {
        synchronized (lock) {
            return List.copyOf(deadlocks.subList((int) Math.min(sequence, deadlocks.size()), deadlocks.size()));
        }
    }

    /// {@return the number of JSON dumps scanned so far, which shows that the scan runs}
    long scans() {
        return scans;
    }

    /// {@return why the watchdog last failed to poll, or `null` once a scan of a dump succeeded since}
    String scanFailure() {
        return scanFailure;
    }

    /// {@return whether the watchdog thread is alive}
    boolean isAlive() {
        return thread.isAlive();
    }

    /// Scans a JSON dump now, as the watchdog thread does on its period, and returns the cycles it holds; a cycle seen
    /// in the previous scan too is recorded.
    List<WaitGraph.Cycle> scanNow() throws IOException {
        synchronized (lock) {
            return scan();
        }
    }

    private void run() {
        while (true) {
            try {
                Thread.sleep(POLL_MILLIS);
            } catch (InterruptedException exception) {
                return;
            }
            try {
                synchronized (lock) {
                    poll();
                }
            } catch (Throwable throwable) {
                scanFailure = throwable.toString();
            }
        }
    }

    private void poll() throws IOException {
        var bean = ManagementFactory.getThreadMXBean();
        var platform = bean.findDeadlockedThreads();
        if (platform != null) {
            // the JVM reports every deadlocked thread at once; each cycle of owners is one deadlock
            var infos = new HashMap<Long, java.lang.management.ThreadInfo>();
            for (var info : bean.getThreadInfo(platform, true, true, Integer.MAX_VALUE)) {
                if (info != null) {
                    infos.put(info.getThreadId(), info);
                }
            }
            var done = new HashSet<Long>();
            for (var start : infos.keySet()) {
                var path = new ArrayList<Long>();
                var current = (Long) start;
                while (current != null && infos.containsKey(current) && !done.contains(current)
                        && !path.contains(current)) {
                    path.add(current);
                    var owner = infos.get(current).getLockOwnerId();
                    current = owner < 0 ? null : owner;
                }
                if (current != null && path.contains(current)) {
                    var cycle = path.subList(path.indexOf(current), path.size());
                    var ids = new long[cycle.size()];
                    for (var index = 0; index < ids.length; index++) {
                        ids[index] = cycle.get(index);
                    }
                    if (reported.add(WaitGraph.key(ids))) {
                        var description = new StringBuilder("deadlock of ").append(ids.length)
                                .append(" platform threads (ThreadMXBean):\n");
                        for (var id : cycle) {
                            description.append(ThreadDumps.describe(infos.get(id)));
                        }
                        record(description.toString(), "deadlock");
                    }
                }
                done.addAll(path);
            }
        }
        if (System.nanoTime() - lastScan >= SCAN_NANOS) {
            scan();
        }
        var current = running;
        if (current != null && !nearTimeoutDone && current.budgetNanos() != Long.MAX_VALUE) {
            // early enough that a watchdog slowed by a loaded host still writes it before JUnit's timeout fires
            var margin = Math.min(Duration.ofSeconds(5).toNanos(), current.budgetNanos() / 10);
            if (System.nanoTime() - current.startNanos() >= current.budgetNanos() - margin) {
                nearTimeoutDone = true;
                var dump = ThreadDumps.write(current.label() + "-near-timeout",
                        "the test is about to pass its budget of " + Duration.ofNanos(current.budgetNanos()))
                        .analysis();
                if (running == current) {
                    nearTimeoutDump = dump;
                } else {
                    // the test ended while the dump was written: the timeout's own dump, or its pass, replaces it
                    ThreadDumps.delete(dump);
                }
            }
        }
        var deadline = Long.getLong("parley.watchdog.forkDeadlineSeconds", 0);
        if (deadline > 0 && !forkDeadlineDumped) {
            var uptime = ManagementFactory.getRuntimeMXBean().getUptime();
            if (uptime >= deadline * 1000 - FORK_DEADLINE_MARGIN_MILLIS) {
                forkDeadlineDumped = true;
                var label = current == null ? "between-tests" : current.label();
                var dump = ThreadDumps.write("fork-deadline-" + label,
                        "the fork has run for " + uptime + " ms, a minute short of surefire's timeout of "
                                + deadline + " s; running: " + label).analysis();
                System.err.println("[parley-hang-watchdog] the fork nears its timeout; thread dump: " + dump);
            }
        }
        if (deadline > 0 && forkDeadlineDumped
                && ManagementFactory.getRuntimeMXBean().getUptime() >= deadline * 1000 - FORK_HALT_MARGIN_MILLIS) {
            var label = current == null ? "between-tests" : current.label();
            System.err.println("[parley-hang-watchdog] the fork reached its deadline of " + deadline
                    + " s while running " + label + "; halting the JVM with status " + FORK_DEADLINE_EXIT);
            System.err.flush();
            System.out.flush();
            Runtime.getRuntime().halt(FORK_DEADLINE_EXIT);
        }
    }

    private List<WaitGraph.Cycle> scan() throws IOException {
        lastScan = System.nanoTime();
        var directory = ThreadDumps.directory().resolve("scan");
        Files.createDirectories(directory);
        var file = directory.resolve("scan-" + ProcessHandle.current().pid() + ".json");
        Files.deleteIfExists(file);
        List<WaitGraph.Cycle> cycles;
        try {
            var diagnostic = ManagementFactory.getPlatformMXBean(com.sun.management.HotSpotDiagnosticMXBean.class);
            diagnostic.dumpThreads(file.toAbsolutePath().toString(),
                    com.sun.management.HotSpotDiagnosticMXBean.ThreadDumpFormat.JSON);
            cycles = WaitGraph.read(file).cycles();
        } finally {
            Files.deleteIfExists(file);
        }
        scans++;
        scanFailure = null;
        var keys = WaitGraph.keys(cycles);
        for (var cycle : cycles) {
            var key = cycle.key();
            if (candidates.contains(key) && reported.add(key)) {
                record(cycle.describe(), "deadlock");
            }
        }
        candidates = keys;
        return cycles;
    }

    private void record(String description, String label) {
        Path dump;
        try {
            dump = ThreadDumps.write(label, "the hang watchdog found a deadlock:\n" + description).analysis();
        } catch (IOException | RuntimeException exception) {
            dump = null;
        }
        var deadlock = new Deadlock(deadlocks.size() + 1, description, dump);
        deadlocks.add(deadlock);
        System.err.println("[parley-hang-watchdog] " + description + "thread dump: " + dump);
    }

    private static void burn() {
        var value = 0L;
        while (true) {
            for (var index = 0; index < 1_000_000; index++) {
                value = value * 6364136223846793005L + 1442695040888963407L;
            }
            if (value == 42) {
                Thread.onSpinWait();
            }
        }
    }
}
