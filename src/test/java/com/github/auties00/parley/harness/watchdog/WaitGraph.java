package com.github.auties00.parley.harness.watchdog;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/// The wait-for graph of one JSON thread dump of the JDK (`HotSpotDiagnosticMXBean.dumpThreads`), virtual threads
/// included, which `ThreadMXBean.findDeadlockedThreads` does not see.
///
/// A thread waits for another when it is `BLOCKED` entering a monitor the other holds (`blockedOn` against the
/// other's `monitorsOwned`), or `WAITING` without a timeout on an ownable synchronizer whose owner the dump names
/// (`parkBlocker.owner`, a `ReentrantLock` for example). A thread in `Object.wait`, a timed wait or a park without an
/// owner waits for no thread in particular and has no edge. Every thread has at most one edge, so each cycle is a set
/// of threads that wait for each other forever: a deadlock.
///
/// A dump is not one atomic snapshot (each thread is sampled in turn), so a cycle read from one dump is only a
/// candidate; [HangWatchdog] reports one only when the next dump shows the same cycle again.
final class WaitGraph {
    /// One thread of a dump.
    ///
    /// @param tid the thread id, as the dump writes it
    /// @param name the thread name, empty for an unnamed virtual thread
    /// @param virtual whether it is a virtual thread
    /// @param state the `Thread.State` name
    /// @param waitsFor the thread id this thread waits for, or `null`
    /// @param resource the monitor or synchronizer this thread waits for, or `null`
    /// @param stack the stack frames, innermost first
    record DumpedThread(String tid, String name, boolean virtual, String state, String waitsFor, String resource,
                        List<String> stack) {
        /// {@return a short label for a report: the name, id and kind}
        String label() {
            return "\"" + name + "\" #" + tid + (virtual ? " virtual" : "");
        }
    }

    /// One edge of a cycle: `waiter` waits for `resource`, which `owner` holds.
    record Link(DumpedThread waiter, String resource, DumpedThread owner) {
    }

    /// A set of threads that wait for each other.
    ///
    /// @param links the edges, each one's owner the next one's waiter
    record Cycle(List<Link> links) {
        /// {@return a key equal for the same threads in any rotation, the form [#key(long\[\])] gives too}
        String key() {
            var ids = new long[links.size()];
            for (var index = 0; index < ids.length; index++) {
                ids[index] = Long.parseLong(links.get(index).waiter().tid());
            }
            return WaitGraph.key(ids);
        }

        /// {@return the cycle with every thread's stack, for a report}
        String describe() {
            var result = new StringBuilder("deadlock of ").append(links.size()).append(" threads:\n");
            for (var link : links) {
                result.append("  ").append(link.waiter().label()).append(' ').append(link.waiter().state())
                        .append(" waits for ").append(link.resource()).append(", held by ")
                        .append(link.owner().label()).append('\n');
            }
            for (var link : links) {
                result.append("  stack of ").append(link.waiter().label()).append(":\n");
                for (var frame : link.waiter().stack()) {
                    result.append("    at ").append(frame).append('\n');
                }
            }
            return result.toString();
        }
    }

    private final Map<String, DumpedThread> threads;

    private WaitGraph(Map<String, DumpedThread> threads) {
        this.threads = threads;
    }

    /// {@return the wait-for graph of the JSON thread dump in `file`}
    static WaitGraph read(Path file) throws IOException {
        return parse(Files.readString(file));
    }

    /// {@return the wait-for graph of a JSON thread dump}
    ///
    /// @throws IllegalArgumentException if `json` is not a JDK thread dump
    static WaitGraph parse(String json) {
        if (!(Json.parse(json) instanceof Map<?, ?> root) || !(root.get("threadDump") instanceof Map<?, ?> dump)
                || !(dump.get("threadContainers") instanceof List<?> containers)) {
            throw new IllegalArgumentException("not a JDK thread dump");
        }
        var raw = new ArrayList<Map<?, ?>>();
        for (var container : containers) {
            if (container instanceof Map<?, ?> map && map.get("threads") instanceof List<?> list) {
                for (var thread : list) {
                    if (thread instanceof Map<?, ?> entry) {
                        raw.add(entry);
                    }
                }
            }
        }
        // the owner of each monitor, from every thread's monitorsOwned
        var monitorOwners = new HashMap<String, String>();
        for (var thread : raw) {
            if (thread.get("monitorsOwned") instanceof List<?> owned) {
                for (var frame : owned) {
                    if (frame instanceof Map<?, ?> map && map.get("locks") instanceof List<?> locks) {
                        for (var lock : locks) {
                            if (lock instanceof String name) {
                                monitorOwners.put(name, (String) thread.get("tid"));
                            }
                        }
                    }
                }
            }
        }
        var threads = new LinkedHashMap<String, DumpedThread>();
        for (var thread : raw) {
            var tid = (String) thread.get("tid");
            var state = String.valueOf(thread.get("state"));
            String waitsFor = null;
            String resource = null;
            if (state.equals("BLOCKED") && thread.get("blockedOn") instanceof String monitor) {
                resource = monitor;
                waitsFor = monitorOwners.get(monitor);
            } else if (state.equals("WAITING") && thread.get("parkBlocker") instanceof Map<?, ?> blocker
                    && blocker.get("owner") instanceof String owner) {
                resource = String.valueOf(blocker.get("object"));
                waitsFor = owner;
            }
            var stack = new ArrayList<String>();
            if (thread.get("stack") instanceof List<?> frames) {
                for (var frame : frames) {
                    stack.add(String.valueOf(frame));
                }
            }
            threads.put(tid, new DumpedThread(tid, String.valueOf(thread.get("name")),
                    Boolean.TRUE.equals(thread.get("virtual")), state, waitsFor, resource, List.copyOf(stack)));
        }
        return new WaitGraph(threads);
    }

    /// {@return the threads of the dump}
    List<DumpedThread> threads() {
        return List.copyOf(threads.values());
    }

    /// {@return every cycle of the graph, each once}
    List<Cycle> cycles() {
        var result = new ArrayList<Cycle>();
        var done = new HashSet<String>();
        for (var start : threads.keySet()) {
            if (done.contains(start)) {
                continue;
            }
            // each thread has at most one edge: follow it until the path ends or meets itself
            var path = new ArrayList<String>();
            var onPath = new HashMap<String, Integer>();
            var current = start;
            while (current != null && !done.contains(current) && !onPath.containsKey(current)) {
                onPath.put(current, path.size());
                path.add(current);
                var thread = threads.get(current);
                current = thread == null ? null : thread.waitsFor();
            }
            if (current != null && onPath.containsKey(current)) {
                var links = new ArrayList<Link>();
                for (var index = onPath.get(current); index < path.size(); index++) {
                    var waiter = threads.get(path.get(index));
                    links.add(new Link(waiter, waiter.resource(), threads.get(waiter.waitsFor())));
                }
                result.add(new Cycle(List.copyOf(links)));
            }
            done.addAll(path);
        }
        return result;
    }

    /// {@return the key of a deadlock of the threads `ids`, whichever detector found it}
    static String key(long[] ids) {
        var sorted = ids.clone();
        java.util.Arrays.sort(sorted);
        return "threads " + java.util.Arrays.toString(sorted);
    }

    /// {@return the keys of `cycles`}
    static Set<String> keys(List<Cycle> cycles) {
        var result = new HashSet<String>();
        for (var cycle : cycles) {
            result.add(cycle.key());
        }
        return result;
    }
}
