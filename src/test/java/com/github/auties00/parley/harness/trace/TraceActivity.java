package com.github.auties00.parley.harness.trace;

import java.time.Duration;

/// The count of a trace's deliveries handed to another thread and not finished yet, which [TraceContext#settle()]
/// waits for.
final class TraceActivity {
    private int busy;

    /// Counts a delivery handed to another thread.
    synchronized void begin() {
        busy++;
    }

    /// Counts a delivery that finished, or will never run.
    synchronized void end() {
        if (--busy <= 0) {
            busy = 0;
            notifyAll();
        }
    }

    /// Waits until no delivery is under way, in real time.
    ///
    /// @return whether none is
    synchronized boolean awaitIdle(Duration timeout) throws InterruptedException {
        var deadline = System.nanoTime() + timeout.toNanos();
        while (busy > 0) {
            var left = deadline - System.nanoTime();
            if (left <= 0) {
                return false;
            }
            wait(Math.max(1, left / 1_000_000));
        }
        return true;
    }
}
