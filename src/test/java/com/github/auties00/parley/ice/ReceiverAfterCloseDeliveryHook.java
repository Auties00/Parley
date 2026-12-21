package com.github.auties00.parley.ice;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/// The pause [ReceiverStartedAfterCloseTest] splices into `IceAgent` right before each call of the packet receiver and
/// of the STUN receiver: it holds the reader there, as a thread descheduled at that instruction would be. Always
/// loaded by the application class loader, so the test and the instrumented agent share it; [#reset()] rearms it for
/// the next scenario.
public final class ReceiverAfterCloseDeliveryHook {
    public static final AtomicBoolean ARMED = new AtomicBoolean();
    public static volatile CountDownLatch REACHED = new CountDownLatch(1);
    public static volatile CountDownLatch RELEASE = new CountDownLatch(1);

    private ReceiverAfterCloseDeliveryHook() {
    }

    /// Disarms the hook and gives it fresh latches.
    public static void reset() {
        ARMED.set(false);
        REACHED = new CountDownLatch(1);
        RELEASE = new CountDownLatch(1);
    }

    /// Called by the instrumented agent; pauses the first delivery after the hook is armed.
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
