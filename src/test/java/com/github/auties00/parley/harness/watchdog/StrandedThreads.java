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
        var first = candidates(mark);
        if (first.isEmpty()) {
            return List.of();
        }
        Thread.sleep(GRACE_MILLIS);
        var second = candidates(mark);
        var result = new ArrayList<Stranded>();
        for (var thread : second) {
            var earlier = first.stream().filter(candidate -> candidate.thread().tid().equals(thread.thread().tid()))
                    .findFirst();
            if (earlier.isPresent() && earlier.get().thread().stack().equals(thread.thread().stack())
                    && REPORTED.add(thread.thread().tid())) {
                result.add(thread);
            }
        }
        return result;
    }

    /// {@return every thread of the JVM stranded in Parley now, reported or not, for the end-of-run summary}
    static List<Stranded> all() throws IOException {
        return candidates(0);
    }

    private static List<Stranded> candidates(long mark) throws IOException {
        var directory = ThreadDumps.directory().resolve("scan");
        Files.createDirectories(directory);
        var file = directory.resolve("stranded-" + ProcessHandle.current().pid() + ".json");
        Files.deleteIfExists(file);
        WaitGraph graph;
        try {
            ManagementFactory.getPlatformMXBean(HotSpotDiagnosticMXBean.class)
                    .dumpThreads(file.toAbsolutePath().toString(), HotSpotDiagnosticMXBean.ThreadDumpFormat.JSON);
            graph = WaitGraph.read(file);
        } finally {
            Files.deleteIfExists(file);
        }
        return strandedIn(graph, mark);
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
