package com.github.auties00.parley.harness.watchdog;

import com.sun.management.HotSpotDiagnosticMXBean;

import java.io.IOException;
import java.lang.management.LockInfo;
import java.lang.management.ManagementFactory;
import java.lang.management.ThreadInfo;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

/// Writes thread dumps under `target/thread-dumps`, which CI uploads on every run.
///
/// Each dump is three files sharing a name: `.json` and `.txt`, the JDK's own dumps of every thread, virtual threads
/// included (`HotSpotDiagnosticMXBean.dumpThreads`), and `-analysis.txt`, the reason, the deadlocks of the JSON dump's
/// wait-for graph ([WaitGraph]) and of `ThreadMXBean.findDeadlockedThreads`, and every platform thread with its full
/// stack and the monitors and synchronizers it holds and waits for.
final class ThreadDumps {
    private static final DateTimeFormatter STAMP = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss-SSS");
    private static final AtomicInteger SEQUENCE = new AtomicInteger();

    private ThreadDumps() {
    }

    /// {@return the directory dumps go to: `target/thread-dumps` of the project the tests run in}
    static Path directory() {
        return Path.of(System.getProperty("basedir", System.getProperty("user.dir")), "target", "thread-dumps");
    }

    /// A dump that was written.
    ///
    /// @param analysis the analysis file
    /// @param cycles the wait-for cycles of the JSON dump, empty if it could not be read
    record Dump(Path analysis, List<WaitGraph.Cycle> cycles) {
    }

    /// Writes a dump of every thread.
    ///
    /// @param label what the dump is about, a test name for example; made safe for a file name
    /// @param reason why it was taken, written at the top of the analysis
    static Dump write(String label, String reason) throws IOException {
        var directory = directory();
        Files.createDirectories(directory);
        var base = STAMP.format(LocalDateTime.now()) + "-" + SEQUENCE.incrementAndGet() + "-" + safe(label);
        var json = directory.resolve(base + ".json");
        var text = directory.resolve(base + ".txt");
        var analysis = directory.resolve(base + "-analysis.txt");
        var diagnostic = ManagementFactory.getPlatformMXBean(HotSpotDiagnosticMXBean.class);
        diagnostic.dumpThreads(json.toAbsolutePath().toString(), HotSpotDiagnosticMXBean.ThreadDumpFormat.JSON);
        diagnostic.dumpThreads(text.toAbsolutePath().toString(), HotSpotDiagnosticMXBean.ThreadDumpFormat.TEXT_PLAIN);
        var report = new StringBuilder();
        report.append(reason).append('\n');
        report.append("label: ").append(label).append('\n');
        report.append("full dumps: ").append(json.getFileName()).append(", ").append(text.getFileName()).append("\n\n");
        List<WaitGraph.Cycle> cycles = List.of();
        try {
            cycles = WaitGraph.read(json).cycles();
            report.append("wait-for cycles in the dump (virtual threads included): ").append(cycles.size()).append('\n');
            for (var cycle : cycles) {
                report.append(cycle.describe());
            }
        } catch (RuntimeException exception) {
            report.append("the JSON dump could not be read: ").append(exception).append('\n');
        }
        report.append('\n').append(platformThreads());
        Files.writeString(analysis, report);
        return new Dump(analysis, cycles);
    }

    /// Deletes the three files of the dump whose analysis is `analysis`.
    static void delete(Path analysis) throws IOException {
        var name = analysis.getFileName().toString();
        var base = name.substring(0, name.length() - "-analysis.txt".length());
        Files.deleteIfExists(analysis);
        Files.deleteIfExists(analysis.resolveSibling(base + ".json"));
        Files.deleteIfExists(analysis.resolveSibling(base + ".txt"));
    }

    /// {@return every platform thread with its full stack and locks, and the deadlocks the JVM reports among them}
    static String platformThreads() {
        var bean = ManagementFactory.getThreadMXBean();
        var result = new StringBuilder();
        var deadlocked = bean.findDeadlockedThreads();
        result.append("ThreadMXBean.findDeadlockedThreads (platform threads only): ")
                .append(deadlocked == null ? "none" : deadlocked.length + " threads").append('\n');
        if (deadlocked != null) {
            for (var info : bean.getThreadInfo(deadlocked, true, true, Integer.MAX_VALUE)) {
                if (info != null) {
                    result.append(describe(info));
                }
            }
        }
        result.append("\nplatform threads:\n");
        for (var info : bean.dumpAllThreads(true, true, Integer.MAX_VALUE)) {
            result.append(describe(info));
        }
        return result.toString();
    }

    /// {@return one thread with its whole stack, unlike `ThreadInfo.toString`, which keeps 8 frames}
    static String describe(ThreadInfo info) {
        var result = new StringBuilder();
        result.append('"').append(info.getThreadName()).append("\" #").append(info.getThreadId())
                .append(info.isDaemon() ? " daemon" : "").append(' ').append(info.getThreadState());
        if (info.getLockName() != null) {
            result.append(" on ").append(info.getLockName());
        }
        if (info.getLockOwnerName() != null) {
            result.append(" owned by \"").append(info.getLockOwnerName()).append("\" #").append(info.getLockOwnerId());
        }
        result.append('\n');
        var stack = info.getStackTrace();
        var monitors = info.getLockedMonitors();
        for (var depth = 0; depth < stack.length; depth++) {
            result.append("    at ").append(stack[depth]).append('\n');
            for (var monitor : monitors) {
                if (monitor.getLockedStackDepth() == depth) {
                    result.append("      - locked ").append(monitor).append('\n');
                }
            }
        }
        List<LockInfo> synchronizers = List.of(info.getLockedSynchronizers());
        if (!synchronizers.isEmpty()) {
            result.append("    holds synchronizers: ").append(synchronizers).append('\n');
        }
        return result.append('\n').toString();
    }

    private static String safe(String label) {
        var cleaned = label.replaceAll("[^A-Za-z0-9._-]+", "_");
        return cleaned.length() > 120 ? cleaned.substring(0, 120) : cleaned;
    }
}
