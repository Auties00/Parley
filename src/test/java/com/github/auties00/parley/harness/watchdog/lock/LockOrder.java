package com.github.auties00.parley.harness.watchdog.lock;

import java.lang.ref.WeakReference;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.LongAdder;
import java.util.concurrent.locks.Lock;

/// The lock-order checker of the test runs: it records, per lock instance, which locks a thread held when it acquired
/// it, and reports a cycle in that order, two locks taken in both orders for example, even when no deadlock formed.
///
/// A cycle is a deadlock waiting for a schedule: the threads that took the locks in opposite orders would block each
/// other forever had they run at the same time. That is the shape of a lock held while a layer calls into the layer
/// below, which calls back up, the cause of the hangs this checker exists for.
///
/// [LockOrderAgent] rewrites Parley's own classes so that every monitor they enter (a `synchronized` block or method)
/// and every `Lock` they acquire calls in here. Only acquisitions made by Parley's code count; a lock the JDK or a
/// library takes is not seen. A lock is identified by its instance, so two instances of one class (the locks of the
/// two ends of an association) are two locks. A `tryLock` cannot block, so it adds no order, but locks taken while it
/// is held do; a thread waiting on a condition or in `Object.wait` is counted as still holding its lock.
///
/// It also reports two hangs no cycle shows: a wait without a limit (`CountDownLatch.await()`, `Future.get()`,
/// `BlockingQueue.take()`, `Thread.join()`, ...) made while a lock is held, whose end nothing guarantees and which no
/// deadlock search can see since the wait has no owner, and a listener that the README lets block (those of the peer
/// layer, of an `IceAgent` and of a `MediaTransport`, [#BLOCKING_EVENTS]) called while a lock is held.
///
/// The calls made on every acquisition allocate nothing once a lock and its orders are known, so the allocation tests
/// still measure Parley.
public final class LockOrder {
    /// A problem the checker found: a cycle, a wait without a limit while a lock is held, or a listener that may
    /// block called while a lock is held.
    ///
    /// @param sequence its number in this JVM, from 1
    /// @param key the sites of the cycle's edges, equal for every occurrence of the same inversion
    /// @param description the threads, locks, sites and the stack of the thread that closed the cycle
    /// @param kind `cycle`, `wait` or `callback`
    public record Violation(long sequence, String key, String description, String kind) {
        /// {@return what the checker found, for a test's failure: "a cycle", "a wait without a limit", ...}
        public String what() {
            return switch (kind) {
                case "wait" -> "a wait without a limit with a lock held";
                case "callback" -> "a listener that may block called with a lock held";
                default -> "a cycle";
            };
        }
    }

    /// The events whose listeners the README lets block, since they run on threads of their own: those of the peer
    /// layer and the event listeners of an `IceAgent` and a `MediaTransport` ("Threads" of the README). A listener
    /// of one of them called while Parley holds a lock would block that lock for as long as it waits.
    private static final java.util.Set<String> BLOCKING_EVENTS = java.util.Set.of(
            "com.github.auties00.parley.peer.PeerConnectionEvent", "com.github.auties00.parley.peer.LocalTrackEvent",
            "com.github.auties00.parley.peer.RemoteTrackEvent", "com.github.auties00.parley.peer.PeerIceTransportEvent",
            "com.github.auties00.parley.peer.DtmfSender$ToneChange",
            "com.github.auties00.parley.datachannel.DataChannelEvent", "com.github.auties00.parley.ice.IceEvent",
            "com.github.auties00.parley.transport.MediaTransportEvent");

    /// Whether the objects of a class are an event of [#BLOCKING_EVENTS].
    private static final ClassValue<Boolean> IS_BLOCKING_EVENT = new ClassValue<>() {
        @Override
        protected Boolean computeValue(Class<?> type) {
            for (var current = type; current != null; current = current.getSuperclass()) {
                if (BLOCKING_EVENTS.contains(current.getName())) {
                    return true;
                }
                for (var parent : current.getInterfaces()) {
                    if (computeValue(parent)) {
                        return true;
                    }
                }
            }
            return false;
        }
    };

    /// The code source of Parley's main classes, set by the agent; a listener of another code source is the
    /// application's (or a test's).
    private static volatile String mainLocation;

    /// Whether a class comes from Parley's main code.
    private static final ClassValue<Boolean> IS_MAIN = new ClassValue<>() {
        @Override
        protected Boolean computeValue(Class<?> type) {
            var domain = type.getProtectionDomain();
            var source = domain == null ? null : domain.getCodeSource();
            return source != null && source.getLocation() != null
                    && source.getLocation().toString().equals(mainLocation);
        }
    };

    /// Names the code source of Parley's main classes; called by the agent once it is installed.
    static void mainLocation(String location) {
        mainLocation = location;
    }

    /// Runs before a call of a wait without a limit in Parley's code (`CountDownLatch.await()`, `Future.get()`,
    /// `BlockingQueue.take()`, `Thread.join()`, `Semaphore.acquire()`, `LockSupport.park()`, ...): fails when the
    /// thread holds a lock, since nothing ends that wait and every thread that wants the lock waits with it, a hang the
    /// deadlock search cannot see because the wait has no owner.
    public static void beforeWait(String call, String site) {
        var held = HELD.get();
        if (held.size > 0) {
            reportHeld("wait", call + " at " + site, held, -1);
        }
    }

    /// Runs before a `Condition.await()` in Parley's code: the condition releases its own lock, so the thread may hold
    /// that one, the last it took, and no other.
    public static void beforeConditionWait(String call, String site) {
        var held = HELD.get();
        if (held.size > 1) {
            reportHeld("wait", call + " at " + site, held, held.size - 1);
        }
    }

    /// Runs before an `Object.wait()` in Parley's code: the wait releases `monitor`, so the thread may hold that one
    /// and no other.
    public static void beforeObjectWait(Object monitor, String site) {
        var held = HELD.get();
        var own = held.indexOf(monitor);
        if (held.size > (own >= 0 ? 1 : 0)) {
            reportHeld("wait", "Object.wait() at " + site, held, own);
        }
    }

    /// Runs before a `Consumer.accept` in Parley's code: fails when the consumer is the application's (its class is
    /// not Parley's main code), the value an event whose listeners may block ([#BLOCKING_EVENTS]), and the thread holds
    /// a lock.
    public static void beforeCallback(Object consumer, Object value, String site) {
        var held = HELD.get();
        if (held.size == 0 || consumer == null || value == null || !IS_BLOCKING_EVENT.get(value.getClass())
                || IS_MAIN.get(consumer.getClass())) {
            return;
        }
        reportHeld("callback", "a listener of " + value.getClass().getName() + " at " + site, held, -1);
    }

    /// The scope a wait or a listener call is reported once in: one per test class, which [#newScope()] starts.
    private static volatile long scope;

    /// Starts a new scope: a wait or a listener call already reported is reported again from now on, once.
    public static void newScope() {
        scope++;
    }

    private static void reportHeld(String kind, String what, Held held, int except) {
        var key = new StringBuilder(kind).append('@').append(scope).append(": ").append(what.replaceAll("@\\w+", ""));
        var description = new StringBuilder(kind.equals("wait") ? "a wait without a limit, " : "")
                .append(what).append(", in thread \"").append(threadName()).append("\" while holding:\n");
        for (var index = 0; index < held.size; index++) {
            if (index == except) {
                continue;
            }
            var node = node(held.locks[index], held.sites[index]);
            description.append("  ").append(node.describe()).append(", acquired at ").append(held.sites[index])
                    .append('\n');
            key.append(" | ").append(held.sites[index]);
        }
        description.append("  stack:\n");
        for (var frame : new Throwable().getStackTrace()) {
            if (!frame.getClassName().equals(LockOrder.class.getName())) {
                description.append("    at ").append(frame).append('\n');
            }
        }
        synchronized (GRAPH) {
            // the same wait or call with the same locks held repeats on every packet: it is one problem, counted
            if (OCCURRENCES.merge(key.toString(), 1, Integer::sum) == 1) {
                VIOLATIONS.add(new Violation(VIOLATIONS.size() + 1, key.toString(), description.toString(), kind));
            }
        }
    }

    /// The locks one thread holds, in acquisition order, with their hold counts and the sites they were taken at.
    private static final class Held {
        Object[] locks = new Object[8];
        int[] counts = new int[8];
        String[] sites = new String[8];
        int size;

        int indexOf(Object lock) {
            for (var index = size - 1; index >= 0; index--) {
                if (locks[index] == lock) {
                    return index;
                }
            }
            return -1;
        }

        void push(Object lock, String site) {
            if (size == locks.length) {
                locks = Arrays.copyOf(locks, size * 2);
                counts = Arrays.copyOf(counts, size * 2);
                sites = Arrays.copyOf(sites, size * 2);
            }
            locks[size] = lock;
            counts[size] = 1;
            sites[size] = site;
            size++;
        }

        void remove(int index) {
            System.arraycopy(locks, index + 1, locks, index, size - index - 1);
            System.arraycopy(counts, index + 1, counts, index, size - index - 1);
            System.arraycopy(sites, index + 1, sites, index, size - index - 1);
            size--;
            locks[size] = null;
            sites[size] = null;
        }
    }

    /// One lock instance: its class, the site it was first acquired at, and the locks acquired while it was held.
    private static final class Node {
        final int id;
        final String type;
        final String firstSite;
        final WeakReference<Object> lock;
        /// The orders out of this lock, while they are few; read without a lock, replaced under [#GRAPH].
        volatile Edge[] successors = new Edge[0];
        /// The orders out of this lock once they are many, a lock that outlives the many it nests (an agent's lock
        /// around one lock per candidate, for example), so a lookup stays constant; `null` until then.
        volatile ConcurrentHashMap<Node, Edge> many;
        /// The size of [#many] at its last pruning of collected locks; guarded by [#GRAPH].
        int prunedAt;

        Node(int id, Object lock, String firstSite) {
            this.id = id;
            this.type = lock.getClass().getName();
            this.firstSite = firstSite;
            this.lock = new WeakReference<>(lock);
        }

        boolean leadsTo(Node node) {
            var map = many;
            if (map != null) {
                return map.containsKey(node);
            }
            for (var edge : successors) {
                if (edge.to == node) {
                    return true;
                }
            }
            return false;
        }

        /// Adds an order; called under [#GRAPH].
        void add(Edge edge) {
            var map = many;
            if (map != null) {
                map.put(edge.to(), edge);
                if (map.size() >= 2 * Math.max(prunedAt, SMALL)) {
                    map.values().removeIf(existing -> existing.to().lock.get() == null);
                    prunedAt = map.size();
                }
                return;
            }
            // the orders to locks that were collected cannot close a cycle any more
            var kept = new ArrayList<Edge>(successors.length + 1);
            for (var existing : successors) {
                if (existing.to().lock.get() != null) {
                    kept.add(existing);
                }
            }
            kept.add(edge);
            if (kept.size() > SMALL) {
                var map2 = new ConcurrentHashMap<Node, Edge>();
                for (var existing : kept) {
                    map2.put(existing.to(), existing);
                }
                prunedAt = map2.size();
                many = map2;
                successors = new Edge[0];
            } else {
                successors = kept.toArray(Edge[]::new);
            }
        }

        /// {@return the orders out of this lock}
        Iterable<Edge> edges() {
            var map = many;
            return map != null ? map.values() : List.of(successors);
        }

        String describe() {
            return "lock#" + id + " (" + type + ", first acquired at " + firstSite + ")";
        }
    }

    /// `to` was acquired at `acquireSite` by `thread` while it held the edge's source, acquired at `holderSite`.
    private record Edge(Node from, Node to, String holderSite, String acquireSite, String thread) {
    }

    /// The most locks one search for a cycle visits, so a lock that leads to a large part of the graph does not stall
    /// every thread that records a new order meanwhile.
    private static final int SEARCH_LIMIT = 20_000;

    /// The most orders out of one lock kept in an array.
    private static final int SMALL = 16;

    private static final ThreadLocal<Held> HELD = ThreadLocal.withInitial(Held::new);
    private static final IdentityTable<Node> NODES = new IdentityTable<>();
    private static final AtomicInteger IDS = new AtomicInteger();
    private static final Object GRAPH = new Object();
    private static final List<Violation> VIOLATIONS = new ArrayList<>();
    private static final Map<String, Integer> OCCURRENCES = new TreeMap<>();
    private static final LongAdder ACQUISITIONS = new LongAdder();
    private static final AtomicLong EDGES = new AtomicLong();
    private static final AtomicLong TRUNCATED = new AtomicLong();
    private static final AtomicLong SEARCH_NANOS = new AtomicLong();
    private static final AtomicLong LONGEST_SEARCH_NANOS = new AtomicLong();

    private LockOrder() {
    }

    /// Replaces `lock.lock()` in Parley's code.
    public static void lock(Lock lock, String site) {
        before(lock, site);
        lock.lock();
        acquired(lock, site);
    }

    /// Replaces `lock.lockInterruptibly()` in Parley's code.
    public static void lockInterruptibly(Lock lock, String site) throws InterruptedException {
        before(lock, site);
        lock.lockInterruptibly();
        acquired(lock, site);
    }

    /// Replaces `lock.tryLock()` in Parley's code.
    public static boolean tryLock(Lock lock, String site) {
        if (!lock.tryLock()) {
            return false;
        }
        acquired(lock, site);
        return true;
    }

    /// Replaces `lock.tryLock(time, unit)` in Parley's code: a wait with a limit ends by itself, so it adds no order.
    public static boolean tryLock(Lock lock, long time, TimeUnit unit, String site) throws InterruptedException {
        if (!lock.tryLock(time, unit)) {
            return false;
        }
        acquired(lock, site);
        return true;
    }

    /// Replaces `lock.unlock()` in Parley's code.
    public static void unlock(Lock lock) {
        lock.unlock();
        released(lock);
    }

    /// Runs before a `monitorenter` of Parley's code.
    public static void beforeMonitor(Object monitor, String site) {
        before(monitor, site);
    }

    /// Runs after a `monitorenter` of Parley's code.
    public static void afterMonitor(Object monitor, String site) {
        acquired(monitor, site);
    }

    /// Runs before a `monitorexit` of Parley's code, and before a `synchronized` method returns or throws.
    public static void releaseMonitor(Object monitor) {
        released(monitor);
    }

    /// Runs first in a `synchronized` method of Parley's code, which holds the monitor already.
    public static void enterSynchronized(Object monitor, String site) {
        before(monitor, site);
        acquired(monitor, site);
    }

    /// {@return the number of cycles found so far}
    public static long sequence() {
        synchronized (GRAPH) {
            return VIOLATIONS.size();
        }
    }

    /// {@return the cycles found after the first `sequence`}
    public static List<Violation> violationsSince(long sequence) {
        synchronized (GRAPH) {
            return List.copyOf(VIOLATIONS.subList((int) Math.min(sequence, VIOLATIONS.size()), VIOLATIONS.size()));
        }
    }

    /// {@return each distinct inversion, by its key, with the number of times it was found}
    public static Map<String, Integer> occurrences() {
        synchronized (GRAPH) {
            return new TreeMap<>(OCCURRENCES);
        }
    }

    /// {@return the locks the calling thread holds, by the instrumented code's count}
    public static int held() {
        return HELD.get().size;
    }

    /// {@return the acquisitions made by instrumented code so far, which shows that the instrumentation runs}
    public static long acquisitions() {
        return ACQUISITIONS.sum();
    }

    /// {@return the searches for a cycle that stopped at the visit limit, each a cycle the checker may have missed}
    public static long truncatedSearches() {
        return TRUNCATED.get();
    }

    /// {@return the time spent searching for cycles, in total and in the longest search, in nanoseconds; every thread
    /// that records a new order waits for a search under way}
    public static long[] searchNanos() {
        return new long[]{SEARCH_NANOS.get(), LONGEST_SEARCH_NANOS.get()};
    }

    /// {@return the distinct lock orders recorded so far}
    public static long edges() {
        return EDGES.get();
    }

    private static void before(Object lock, String site) {
        var held = HELD.get();
        if (held.size == 0 || held.indexOf(lock) >= 0) {
            return;
        }
        for (var index = 0; index < held.size; index++) {
            order(held.locks[index], held.sites[index], lock, site);
        }
    }

    private static void acquired(Object lock, String site) {
        ACQUISITIONS.increment();
        var held = HELD.get();
        var index = held.indexOf(lock);
        if (index >= 0) {
            held.counts[index]++;
        } else {
            held.push(lock, site);
        }
    }

    private static void released(Object lock) {
        var held = HELD.get();
        var index = held.indexOf(lock);
        if (index < 0) {
            // acquired before the instrumentation was installed
            return;
        }
        if (--held.counts[index] == 0) {
            held.remove(index);
        }
    }

    private static Node node(Object lock, String site) {
        var node = NODES.get(lock);
        if (node != null) {
            return node;
        }
        return NODES.computeIfAbsent(lock, key -> new Node(IDS.incrementAndGet(), key, site));
    }

    private static void order(Object holder, String holderSite, Object lock, String site) {
        var from = node(holder, holderSite);
        var to = node(lock, site);
        if (from == to || from.leadsTo(to)) {
            return;
        }
        synchronized (GRAPH) {
            if (from.leadsTo(to)) {
                return;
            }
            var edge = new Edge(from, to, holderSite, site, threadName());
            from.add(edge);
            EDGES.incrementAndGet();
            var started = System.nanoTime();
            var back = path(to, from);
            var took = System.nanoTime() - started;
            SEARCH_NANOS.addAndGet(took);
            if (took > LONGEST_SEARCH_NANOS.get()) {
                LONGEST_SEARCH_NANOS.set(took);
            }
            if (back != null) {
                report(edge, back);
            }
        }
    }

    /// {@return the edges of a path from `start` to `target`, or `null`}
    ///
    /// The path goes through live locks only: a collected lock can never be acquired again, so a cycle through it
    /// can no longer deadlock. The search stops after [#SEARCH_LIMIT] locks, which [#truncatedSearches] counts.
    private static List<Edge> path(Node start, Node target) {
        var previous = new IdentityHashMap<Node, Edge>();
        var queue = new ArrayDeque<Node>();
        queue.add(start);
        previous.put(start, null);
        while (!queue.isEmpty()) {
            var node = queue.poll();
            if (node == target) {
                var path = new ArrayList<Edge>();
                for (var edge = previous.get(target); edge != null; edge = previous.get(edge.from())) {
                    path.addFirst(edge);
                }
                return path;
            }
            if (previous.size() >= SEARCH_LIMIT) {
                TRUNCATED.incrementAndGet();
                return null;
            }
            for (var edge : node.edges()) {
                var next = edge.to();
                if (!previous.containsKey(next) && next.lock.get() != null) {
                    previous.put(next, edge);
                    queue.add(next);
                }
            }
        }
        return null;
    }

    private static void report(Edge closing, List<Edge> back) {
        var cycle = new ArrayList<Edge>();
        cycle.add(closing);
        cycle.addAll(back);
        var sites = new ArrayList<String>();
        for (var edge : cycle) {
            sites.add(edge.holderSite() + " -> " + edge.acquireSite());
        }
        sites.sort(null);
        var key = String.join(" | ", sites);
        var description = new StringBuilder("lock order inversion among ").append(cycle.size()).append(" locks:\n");
        description.append("  thread \"").append(closing.thread()).append("\" acquired ")
                .append(closing.to().describe()).append(" at ").append(closing.acquireSite())
                .append("\n    while holding ").append(closing.from().describe()).append(", acquired at ")
                .append(closing.holderSite()).append('\n');
        for (var edge : back) {
            description.append("  earlier, thread \"").append(edge.thread()).append("\" acquired ")
                    .append(edge.to().describe()).append(" at ").append(edge.acquireSite())
                    .append("\n    while holding ").append(edge.from().describe()).append(", acquired at ")
                    .append(edge.holderSite()).append('\n');
        }
        description.append("  stack of \"").append(closing.thread()).append("\":\n");
        for (var frame : new Throwable().getStackTrace()) {
            if (!frame.getClassName().equals(LockOrder.class.getName())) {
                description.append("    at ").append(frame).append('\n');
            }
        }
        VIOLATIONS.add(new Violation(VIOLATIONS.size() + 1, key, description.toString(), "cycle"));
        OCCURRENCES.merge(key, 1, Integer::sum);
    }

    private static String threadName() {
        var thread = Thread.currentThread();
        var name = thread.getName();
        return (name.isEmpty() ? "<unnamed>" : name) + " #" + thread.threadId() + (thread.isVirtual() ? " virtual" : "");
    }
}
