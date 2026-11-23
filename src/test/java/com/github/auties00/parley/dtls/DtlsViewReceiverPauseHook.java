package com.github.auties00.parley.dtls;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/// The pause [DtlsViewReceiverStartedAfterCloseTest] splices into `DtlsConnection` right before a view hands a packet
/// to its receiver: it holds the delivering thread there, as a thread descheduled at that instruction would be.
/// Always loaded by the application class loader, so the test and the instrumented transport share it.
public final class DtlsViewReceiverPauseHook {
    public static final AtomicBoolean ARMED = new AtomicBoolean();
    public static volatile CountDownLatch REACHED = new CountDownLatch(1);
    public static volatile CountDownLatch RELEASE = new CountDownLatch(1);

    private DtlsViewReceiverPauseHook() {
    }

    /// Disarms the hook and gives it fresh latches, for the next scenario.
    public static void reset() {
        ARMED.set(false);
        REACHED = new CountDownLatch(1);
        RELEASE = new CountDownLatch(1);
    }

    /// Called by the instrumented transport; pauses the first delivery after the hook is armed.
    public static void pause() {
        if (!ARMED.compareAndSet(true, false)) {
            return;
        }
        REACHED.countDown();
        try {
            RELEASE.await(10, TimeUnit.SECONDS);
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
        }
    }
}
