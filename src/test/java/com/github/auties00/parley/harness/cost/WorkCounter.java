package com.github.auties00.parley.harness.cost;

/// The work counter the instrumented classes call: one tick on entry to every method and one before every backward
/// branch, so a loop counts its iterations and a recursion its calls. Only the ticks of the measured thread count, and
/// each tick is attributed to the method it ran in, so a failed check names the methods whose work grew.
///
/// The count depends on the bytecode a run executes and on nothing else: not on the JIT, the clock or the load of the
/// host. Work done in JDK code (a `List.indexOf`, a stream's own loop) is not counted, only the Parley methods it calls
/// back, and work handed to another thread is not counted either.
///
/// The class is loaded by the [CountingLoader] that loads the instrumented classes, never by the class path loader the
/// test runs in, so it holds only boot types across that boundary.
public final class WorkCounter {
    /// The thread whose ticks count, or `null` while nothing is measured.
    private static volatile Thread measured;
    /// The ticks of each method, by the id [CountingLoader] gave it.
    private static long[] counts = new long[0];

    private WorkCounter() {
        throw new AssertionError();
    }

    /// Counts one unit of work of the method `id` when the calling thread is the measured one.
    public static void tick(int id) {
        if (Thread.currentThread() == measured) {
            counts[id]++;
        }
    }

    /// Clears the counts of `methods` methods and starts counting the calling thread.
    static void start(int methods) {
        if (counts.length != methods) {
            counts = new long[methods];
        } else {
            java.util.Arrays.fill(counts, 0);
        }
        measured = Thread.currentThread();
    }

    /// Stops counting and returns the ticks of each method since [#start(int)].
    static long[] stop() {
        measured = null;
        return counts.clone();
    }
}
