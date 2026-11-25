package com.github.auties00.parley.cc;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback;
import com.github.auties00.parley.rtp.rtcp.TransportFeedback;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The feedback generators may be driven from any thread (`sendFeedback()` is public, the generator thread sends on
/// its own schedule). Each call numbers its messages (the transport-cc feedback packet count) and moves the reported
/// window on under the generator's lock, so the sink must receive them in that order, never as a network that
/// reorders feedback would.
@DisplayName("feedback generators called from several threads")
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class FeedbackDeliveredOutOfOrderTest {
    /// How long each test looks for a reordered delivery.
    private static final long RUN_NANOS = TimeUnit.SECONDS.toNanos(8);

    /// How far the RFC 8888 recorder may run past the end of the last report delivered, well inside the generator's
    /// window.
    private static final int RECORD_AHEAD = 4096;

    /// The threads calling `sendFeedback()` at once.
    private static final int SENDERS = 4;

    /// Runs `record` on one thread and `send` on [#SENDERS] threads until `failure` holds a message or the run ends.
    private static void race(Runnable record, Runnable send, AtomicReference<String> failure) throws InterruptedException {
        var stop = new AtomicBoolean();
        var threads = new ArrayList<Thread>();
        threads.add(Thread.ofPlatform().start(() -> {
            while (!stop.get()) {
                record.run();
            }
        }));
        for (var index = 0; index < SENDERS; index++) {
            threads.add(Thread.ofPlatform().start(() -> {
                while (!stop.get()) {
                    send.run();
                }
            }));
        }
        var deadline = System.nanoTime() + RUN_NANOS;
        while (failure.get() == null && System.nanoTime() < deadline) {
            Thread.sleep(20);
        }
        stop.set(true);
        for (var thread : threads) {
            thread.join();
        }
    }

    @Test
    @DisplayName("transport-cc feedback reaches the sink in the order of its feedback packet count")
    void transportFeedbackCountOrder() throws InterruptedException {
        var failure = new AtomicReference<String>();
        var last = new int[]{-1};
        var delivered = new long[1];
        var generator = TransportFeedbackGenerator.create(1, MonotonicClock.system(), packet -> {
            // the sink is called serially, so its state needs no lock
            var count = ((TransportFeedback) packet).feedbackCount();
            if (last[0] >= 0 && count != ((last[0] + 1) & 0xFF) && failure.get() == null) {
                failure.set("feedback packet count " + count + " sent after " + last[0] + " (delivery " + delivered[0]
                        + ")");
            }
            last[0] = count;
            delivered[0]++;
        });
        var sequence = new int[1];
        race(() -> generator.onPacketReceived(2, sequence[0]++ & 0xFFFF, 1200, System.nanoTime()),
                generator::sendFeedback, failure);
        assertNull(failure.get());
        assertTrue(delivered[0] > 1000, "too few feedback messages to judge: " + delivered[0]);
    }

    @Test
    @DisplayName("RFC 8888 feedback reaches the sink in the order of the windows it reports")
    void congestionControlFeedbackOrder() throws InterruptedException {
        var failure = new AtomicReference<String>();
        var last = new int[]{-1};
        var delivered = new long[1];
        var reportedEnd = new AtomicInteger();
        var generator = CongestionControlFeedbackGenerator.create(1, MonotonicClock.system(), packet -> {
            var feedback = (CongestionControlFeedback) packet;
            for (var report : feedback.reports()) {
                var begin = report.beginSequence();
                // the recorder stays at most RECORD_AHEAD numbers past the last one delivered, so a begin that is
                // behind the last one by less than half the space went backwards
                if (last[0] >= 0 && begin != last[0] && ((last[0] - begin) & 0xFFFF) < 0x8000
                        && failure.get() == null) {
                    failure.set("a report beginning at " + begin + " sent after one beginning at " + last[0]
                            + " (delivery " + delivered[0] + ")");
                }
                last[0] = begin;
                reportedEnd.set(report.beginSequence() + report.metrics().size());
            }
            delivered[0]++;
        });
        var sequence = new int[1];
        race(() -> {
            // a recorder that outruns the feedback by a whole window restarts it, a jump the check above could not
            // tell from a step back
            if (((sequence[0] - reportedEnd.get()) & 0xFFFF) > RECORD_AHEAD) {
                Thread.onSpinWait();
                return;
            }
            generator.onPacketReceived(2, sequence[0]++ & 0xFFFF, System.nanoTime());
        }, generator::sendFeedback, failure);
        assertNull(failure.get());
        assertTrue(delivered[0] > 1000, "too few feedback messages to judge: " + delivered[0]);
    }
}
