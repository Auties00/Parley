package com.github.auties00.parley.harness.cost;

/// The work counter the instrumented classes call: one tick on entry to every method and one before every backward
/// branch, so a loop counts its iterations and a recursion its calls. Only the ticks of the measured thread count, and
/// each tick is attributed to the method it ran in, so a failed check names the methods whose work grew.
///
/// The count depends on the bytecode a run executes and on nothing else: not on the JIT, the clock or the load of the
/// host. Work done in JDK code is counted apart, as [#jdk(int, long)]: the elements, characters or slots that the JDK
/// methods [JdkWork] lists visit when the library calls them, attributed to the calling method; the work of the JDK
/// bulk methods it lists (array fills and comparisons, buffer copies, string comparisons, digests, ciphers, regular
/// expressions) is a counter of its own, [#bulk(int, long)], so the figures of the first three counters, and the
/// baselines the owner approved for them, keep their meaning. A JDK loop the library
/// does not call through one of those (a stream's own loop) counts only the Parley methods it calls back, and work
/// handed to another thread is not counted either.
///
/// The class is loaded by the [CountingLoader] that loads the instrumented classes, never by the class path loader the
/// test runs in, so it holds only boot types across that boundary.
public final class WorkCounter {
    /// The thread whose ticks count, or `null` while nothing is measured.
    private static volatile Thread measured;
    /// The ticks of each method, by the id [CountingLoader] gave it.
    private static long[] counts = new long[0];
    /// The JDK work each method's calls caused, by the id [CountingLoader] gave it.
    private static long[] jdkCounts = new long[0];
    /// The work of the JDK bulk methods each method's calls caused, by the id [CountingLoader] gave it.
    private static long[] bulkCounts = new long[0];

    private WorkCounter() {
        throw new AssertionError();
    }

    /// Counts one unit of work of the method `id` when the calling thread is the measured one.
    public static void tick(int id) {
        if (Thread.currentThread() == measured) {
            counts[id]++;
        }
    }

    /// Counts `weight` units of JDK work caused by a call of the method `id` when the calling thread is the measured
    /// one.
    public static void jdk(int id, long weight) {
        if (Thread.currentThread() == measured) {
            jdkCounts[id] += weight;
        }
    }

    /// Counts `weight` units of work of a JDK bulk method (an array fill or comparison, a buffer copy, a digest
    /// update, ...) caused by a call of the method `id` when the calling thread is the measured one.
    public static void bulk(int id, long weight) {
        if (Thread.currentThread() == measured) {
            bulkCounts[id] += weight;
        }
    }

    /// Clears the counts of `methods` methods and starts counting the calling thread.
    static void start(int methods) {
        if (counts.length != methods) {
            counts = new long[methods];
            jdkCounts = new long[methods];
            bulkCounts = new long[methods];
        } else {
            java.util.Arrays.fill(counts, 0);
            java.util.Arrays.fill(jdkCounts, 0);
            java.util.Arrays.fill(bulkCounts, 0);
        }
        measured = Thread.currentThread();
    }

    /// Stops counting and returns the ticks of each method since [#start(int)].
    static long[] stop() {
        measured = null;
        return counts.clone();
    }

    /// {@return the JDK work of each method since [#start(int)]; call after [#stop()]}
    static long[] jdkWork() {
        return jdkCounts.clone();
    }

    /// {@return the JDK bulk work of each method since [#start(int)]; call after [#stop()]}
    static long[] bulkWork() {
        return bulkCounts.clone();
    }
}
