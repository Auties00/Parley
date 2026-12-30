package com.github.auties00.parley.harness.watchdog;

import com.sun.management.HotSpotDiagnosticMXBean;

import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/// Finds the threads a test class left waiting forever inside Parley: the part of "no thread waits forever" that a
/// deadlock search cannot see, such as a thread parked on a condition whose signal was lost.
///
/// A thread is stranded when a JSON thread dump (virtual threads included) taken after its class ended shows it
/// - created after the class started: its id is above the class's mark, since the JDK numbers threads in creation
///   order;
/// - `WAITING` with no timeout, or `BLOCKED`, in two dumps taken [#GRACE_MILLIS] apart, at the same frame, so a thread
///   still winding down after a `close()` is not one;
/// - with the innermost frame outside the JDK in Parley's main code, so a test's own latch or a JUnit worker is not
///   one.
///
/// A thread busy in Parley is stranded too, though it never waits: one created after the class started and, in both
/// dumps, a virtual thread `RUNNABLE` with a frame of Parley's main code (it holds a carrier it never gives back, so
/// the virtual threads of every later class starve), or a platform thread `RUNNABLE` there or `TIMED_WAITING` with
/// its innermost frame outside the JDK in Parley's main code that spent at least a tenth of the grace period on a processor
/// between the dumps (a loop that spins, or keeps waking up, after its owner was closed).
///
/// Each stranded thread is reported once. `-Dparley.watchdog.stranded=false` turns the check off.
final class StrandedThreads {
    /// How long a thread may still be winding down after its class ended.
    static final long GRACE_MILLIS = Long.getLong("parley.watchdog.strandedGraceMillis", 1000);

    private static final String PARLEY = "com.github.auties00.parley.";
    private static final String ANCHOR = "com.github.auties00.parley.peer.PeerConnection";
    private static final Pattern FRAME = Pattern.compile("^(?:[^/(]*/)*([\\w.$]+)\\.([\\w$<>]+)\\(.*$");
    private static final Set<String> REPORTED = ConcurrentHashMap.newKeySet();
    private static final Map<String, Boolean> MAIN_CLASSES = new ConcurrentHashMap<>();
    private static volatile String mainLocation;

    private StrandedThreads() {
    }

    /// {@return whether the check is on}
    static boolean enabled() {
        return Boolean.parseBoolean(System.getProperty("parley.watchdog.stranded", "true"));
    }

    /// {@return a mark: every thread created after this call has a greater id}
    static long mark() {
        return Thread.ofVirtual().unstarted(() -> {
        }).threadId();
    }

    /// One stranded thread.
    ///
    /// @param thread the thread as the dump shows it
    /// @param frame the innermost Parley frame
    record Stranded(WaitGraph.DumpedThread thread, String frame) {
        /// {@return the thread with its stack, for a report}
        String describe() {
            var result = new StringBuilder("  ").append(thread.label()).append(' ').append(thread.state())
                    .append(" in ").append(frame);
            if (thread.resource() != null) {
                result.append(", waiting for ").append(thread.resource());
            }
            result.append('\n');
            for (var line : thread.stack()) {
                result.append("    at ").append(line).append('\n');
            }
            return result.toString();
        }
    }

    /// {@return the threads created after `mark` that are stranded in Parley, not reported before}
    static List<Stranded> since(long mark) throws IOException, InterruptedException {
        var firstGraph = dump();
        var first = strandedIn(firstGraph, mark);
        var busyFirst = busyIn(firstGraph, mark);
        if (first.isEmpty() && busyFirst.isEmpty()) {
            return List.of();
        }
        var cpuFirst = cpuTimes(busyFirst);
        Thread.sleep(GRACE_MILLIS);
        var secondGraph = dump();
        var second = strandedIn(secondGraph, mark);
        var result = new ArrayList<Stranded>();
        for (var thread : second) {
            var earlier = first.stream().filter(candidate -> candidate.thread().tid().equals(thread.thread().tid()))
                    .findFirst();
            if (earlier.isPresent() && earlier.get().thread().stack().equals(thread.thread().stack())
                    && REPORTED.add(thread.thread().tid())) {
                result.add(thread);
            }
        }
        for (var thread : spinning(busyFirst, busyIn(secondGraph, mark), cpuFirst, cpuTimes(busyIn(secondGraph, mark)))) {
            if (REPORTED.add(thread.thread().tid())) {
                result.add(thread);
            }
        }
        return result;
    }

    /// The share of the grace period a platform thread must spend on a processor, between the two dumps, to count as
    /// busy: a tenth of it, more than a thread winding down or waiting for a timer spends, and less than a spinning
    /// thread gets on a host the other processes load (a half was missed under the load of two other builds).
    static final double BUSY_SHARE = 0.1;

    /// {@return the threads of `graph` created after `mark` that may be busy in Parley: `RUNNABLE` with a frame of
    /// Parley's main code anywhere on the stack (a loop that never parks), or a platform thread `TIMED_WAITING` with
    /// the innermost frame outside the JDK in Parley's main code (a loop that keeps waking up)}
    static List<Stranded> busyIn(WaitGraph graph, long mark) {
        var result = new ArrayList<Stranded>();
        var seen = new HashSet<String>();
        for (var thread : graph.threads()) {
            if (!seen.add(thread.tid()) || !createdAfter(thread, mark)) {
                continue;
            }
            if (thread.state().equals("RUNNABLE")) {
                for (var frame : thread.stack()) {
                    if (isParleyMain(className(frame))) {
                        result.add(new Stranded(thread, frame));
                        break;
                    }
                }
            } else if (thread.state().equals("TIMED_WAITING") && !thread.virtual()) {
                var frame = innermostOutsideJdk(thread.stack());
                if (frame != null && isParleyMain(className(frame))) {
                    result.add(new Stranded(thread, frame));
                }
            }
        }
        return result;
    }

    /// {@return the threads busy in both dumps: a virtual thread `RUNNABLE` in both (mounted on a carrier it never
    /// gives back, which starves every other virtual thread of the JVM), and a platform thread that spent at least
    /// [#BUSY_SHARE] of the grace period on a processor between them; a thread that ended between the dumps is none}
    static List<Stranded> spinning(List<Stranded> first, List<Stranded> second, Map<String, Long> cpuFirst,
                                   Map<String, Long> cpuSecond) {
        var result = new ArrayList<Stranded>();
        for (var thread : second) {
            var tid = thread.thread().tid();
            var earlier = first.stream().filter(candidate -> candidate.thread().tid().equals(tid)).findFirst();
            if (earlier.isEmpty()) {
                continue;
            }
            if (thread.thread().virtual()) {
                if (thread.thread().state().equals("RUNNABLE") && earlier.get().thread().state().equals("RUNNABLE")) {
                    result.add(thread);
                }
                continue;
            }
            var before = cpuFirst.getOrDefault(tid, -1L);
            var after = cpuSecond.getOrDefault(tid, -1L);
            if (before >= 0 && after >= 0 && after - before >= BUSY_SHARE * GRACE_MILLIS * 1_000_000) {
                result.add(thread);
            }
        }
        return result;
    }

    /// {@return the processor time each platform thread of `threads` has used, in nanoseconds, by id; a virtual
    /// thread, or one the JVM cannot measure, has none}
    private static Map<String, Long> cpuTimes(List<Stranded> threads) {
        var bean = ManagementFactory.getThreadMXBean();
        var result = new java.util.HashMap<String, Long>();
        if (!bean.isThreadCpuTimeSupported()) {
            return result;
        }
        for (var thread : threads) {
            if (!thread.thread().virtual()) {
                try {
                    var time = bean.getThreadCpuTime(Long.parseLong(thread.thread().tid()));
                    if (time >= 0) {
                        result.put(thread.thread().tid(), time);
                    }
                } catch (NumberFormatException | UnsupportedOperationException _) {
                }
            }
        }
        return result;
    }

    private static boolean createdAfter(WaitGraph.DumpedThread thread, long mark) {
        try {
            return Long.parseLong(thread.tid()) > mark;
        } catch (NumberFormatException _) {
            return false;
        }
    }

    /// {@return every thread of the JVM stranded in Parley now, reported or not, for the end-of-run summary}
    static List<Stranded> all() throws IOException {
        return candidates(0);
    }

    private static List<Stranded> candidates(long mark) throws IOException {
        return strandedIn(dump(), mark);
    }

    /// {@return a JSON thread dump of the JVM, virtual threads included}
    private static WaitGraph dump() throws IOException {
        var directory = ThreadDumps.directory().resolve("scan");
        Files.createDirectories(directory);
        var file = directory.resolve("stranded-" + ProcessHandle.current().pid() + ".json");
        Files.deleteIfExists(file);
        try {
            ManagementFactory.getPlatformMXBean(HotSpotDiagnosticMXBean.class)
                    .dumpThreads(file.toAbsolutePath().toString(), HotSpotDiagnosticMXBean.ThreadDumpFormat.JSON);
            return WaitGraph.read(file);
        } finally {
            Files.deleteIfExists(file);
        }
    }

    /// {@return the threads of `graph` created after `mark` that wait forever in Parley's main code}
    static List<Stranded> strandedIn(WaitGraph graph, long mark) {
        var result = new ArrayList<Stranded>();
        var seen = new HashSet<String>();
        for (var thread : graph.threads()) {
            if (!seen.add(thread.tid())) {
                continue;
            }
            long id;
            try {
                id = Long.parseLong(thread.tid());
            } catch (NumberFormatException _) {
                continue;
            }
            if (id <= mark || !(thread.state().equals("WAITING") || thread.state().equals("BLOCKED"))) {
                continue;
            }
            var frame = innermostOutsideJdk(thread.stack());
            if (frame != null && isParleyMain(className(frame))) {
                result.add(new Stranded(thread, frame));
            }
        }
        return result;
    }

    private static String innermostOutsideJdk(List<String> stack) {
        for (var frame : stack) {
            var name = className(frame);
            if (name == null) {
                continue;
            }
            if (name.startsWith("java.") || name.startsWith("jdk.") || name.startsWith("sun.")
                    || name.startsWith("com.sun.")) {
                continue;
            }
            return frame;
        }
        return null;
    }

    /// {@return the class a frame of a JSON dump names, without its module or loader prefix, or `null`}
    static String className(String frame) {
        var matcher = FRAME.matcher(frame);
        return matcher.matches() ? matcher.group(1) : null;
    }

    /// {@return whether `name` is a class of Parley's main code, not of its tests}
    static boolean isParleyMain(String name) {
        if (name == null || !name.startsWith(PARLEY)) {
            return false;
        }
        return MAIN_CLASSES.computeIfAbsent(name, StrandedThreads::loadedFromMain);
    }

    private static boolean loadedFromMain(String name) {
        try {
            var outer = name.contains("$") ? name.substring(0, name.indexOf('$')) : name;
            var type = Class.forName(outer, false, StrandedThreads.class.getClassLoader());
            var source = type.getProtectionDomain().getCodeSource();
            return source != null && source.getLocation() != null
                    && source.getLocation().toString().equals(mainLocation());
        } catch (ClassNotFoundException | LinkageError _) {
            return false;
        }
    }

    private static String mainLocation() throws ClassNotFoundException {
        var location = mainLocation;
        if (location == null) {
            location = Class.forName(ANCHOR, false, StrandedThreads.class.getClassLoader()).getProtectionDomain()
                    .getCodeSource().getLocation().toString();
            mainLocation = location;
        }
        return location;
    }
}
