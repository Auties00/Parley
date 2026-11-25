package com.github.auties00.parley.cc;

import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Checks that the controller's target listener and the generators' feedback sinks run with no lock held, so a
/// callback that waits for another thread using the same object (a listener applying the target through a worker,
/// a sink handing the message to a sender thread) completes instead of deadlocking.
@DisplayName("callbacks without a lock held")
class CallbackUnderLockTest {
    @Test
    @DisplayName("a target listener can wait for another thread that changes the controller")
    void targetListener() throws Exception {
        var clock = new FakeClock(1_000_000_000L);
        ExecutorService worker = Executors.newSingleThreadExecutor();
        try {
            var controller = new GoogleCongestionController[1];
            var first = new AtomicBoolean(true);
            var outcome = new CompletableFuture<String>();
            controller[0] = new GoogleCongestionController(CongestionConfig.defaults().withClock(clock)
                    .withTargetListener(target -> {
                        if (first.compareAndSet(true, false)) {
                            outcome.complete(await(worker.submit(() -> controller[0].setMaxBitrate(100_000))));
                        }
                    }), false);
            controller[0].setMaxBitrate(200_000);
            assertEquals("completed", outcome.get(10, TimeUnit.SECONDS),
                    "the worker's setMaxBitrate waited for the listener lock the listener held");
        } finally {
            worker.shutdownNow();
        }
    }

    @Test
    @DisplayName("a feedback sink can wait for another thread that sends feedback")
    void feedbackSink() throws Exception {
        var clock = new FakeClock(1_000_000_000L);
        ExecutorService worker = Executors.newSingleThreadExecutor();
        try {
            var generator = new TransportFeedbackGenerator[1];
            var first = new AtomicBoolean(true);
            var outcome = new CompletableFuture<String>();
            Consumer<RtcpPacket> sink = _ -> {
                if (first.compareAndSet(true, false)) {
                    generator[0].onPacketReceived(1, 1, 1_001_000_000L);
                    outcome.complete(await(worker.submit(() -> generator[0].sendFeedback())));
                }
            };
            generator[0] = TransportFeedbackGenerator.create(2, clock, sink);
            generator[0].onPacketReceived(1, 0, 1_000_000_000L);
            generator[0].sendFeedback();
            assertEquals("completed", outcome.get(10, TimeUnit.SECONDS),
                    "the worker's sendFeedback waited for the sink lock the sink held");
        } finally {
            worker.shutdownNow();
        }
    }

    private static String await(Future<?> task) {
        try {
            task.get(2, TimeUnit.SECONDS);
            return "completed";
        } catch (TimeoutException exception) {
            return "deadlocked";
        } catch (Exception exception) {
            return exception.toString();
        }
    }
}
