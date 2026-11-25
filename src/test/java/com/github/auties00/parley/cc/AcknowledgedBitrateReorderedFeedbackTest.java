package com.github.auties00.parley.cc;

import com.github.auties00.parley.rtp.rtcp.TransportFeedback;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority;
import com.github.auties00.parley.rtp.session.SentPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Feedback messages that reach the sender out of order (the reverse path reorders RTCP) make the acknowledged
/// bitrate estimator throw away the bytes of the window it was filling while the time those bytes took still counts,
/// so it reports a fraction of the throughput the receiver acknowledged. GCC caps every increase at 1.5 times that
/// estimate, so the target sticks far below the link.
@DisplayName("acknowledged bitrate under reordered feedback")
class AcknowledgedBitrateReorderedFeedbackTest {
    private static final long MS = 1_000_000L;

    @Test
    @DisplayName("measures the acknowledged throughput whatever order the feedback messages arrive in")
    void estimator() {
        var inOrder = new AcknowledgedBitrateEstimator();
        var swapped = new AcknowledgedBitrateEstimator();
        // 1 Mbit/s: a 1250-byte packet every 10 ms, ten packets per 100 ms feedback message; the second estimator
        // sees every pair of messages swapped
        for (var batch = 0; batch < 100; batch += 2) {
            feed(inOrder, batch);
            feed(inOrder, batch + 1);
            feed(swapped, batch + 1);
            feed(swapped, batch);
        }
        var reference = inOrder.estimate().orElseThrow();
        var reordered = swapped.estimate().orElseThrow();
        assertTrue(reference >= 900_000, "in order: " + reference);
        assertTrue(reordered >= 900_000, "the same packets with every pair of feedback messages swapped: " + reordered
                + " bps, in order " + reference + " bps");
    }

    @Test
    @DisplayName("keeps estimating after the receiver's clock steps back")
    void clockStepBack() {
        var estimator = new AcknowledgedBitrateEstimator();
        for (var batch = 0; batch < 20; batch++) {
            feed(estimator, 1_000 + batch);
        }
        var before = estimator.estimate().orElseThrow();
        // 2 Mbit/s on a clock that restarted far behind the old one
        for (var i = 0; i < 400; i++) {
            estimator.onPacket(i * 5 * MS, 1250);
        }
        var after = estimator.estimate().orElseThrow();
        assertTrue(after > before * 3 / 2, "before " + before + " bps, after " + after + " bps");
    }

    private static void feed(AcknowledgedBitrateEstimator estimator, int batch) {
        for (var i = 0; i < 10; i++) {
            estimator.onPacket((batch * 10L + i) * 10 * MS, 1250);
        }
    }

    @Test
    @DisplayName("lets the target rise past the acknowledged rate limit when feedback messages arrive swapped")
    void controller() {
        var inOrder = run(false);
        var swapped = run(true);
        assertTrue(inOrder >= 1_300_000, "in order: " + inOrder);
        assertTrue(swapped >= 1_300_000, "target with every pair of feedback messages swapped: " + swapped
                + " bps, in order " + inOrder + " bps");
    }

    /// Sends 1 Mbit/s for 20 s over an uncongested path (20 ms each way) and returns the final target.
    private static long run(boolean swapPairs) {
        var clock = new FakeClock(1_000 * MS);
        var controller = new GoogleCongestionController(CongestionConfig.defaults()
                .withBitrates(30_000, 300_000, 10_000_000).withClock(clock), false);
        var messages = new ArrayList<TransportFeedback>();
        var generator = TransportFeedbackGenerator.create(2, clock, packet -> messages.add((TransportFeedback) packet));
        var arrivals = new ArrayList<long[]>();
        var deliveries = new ArrayList<Object[]>();
        List<TransportFeedback> held = new ArrayList<>();
        var sequence = 0;
        for (var t = 0L; t <= 20_000 * MS; t += 10 * MS) {
            clock.set(1_000 * MS + t);
            for (var iterator = arrivals.iterator(); iterator.hasNext(); ) {
                var arrival = iterator.next();
                if (arrival[0] <= clock.nanos()) {
                    generator.onPacketReceived(1, (int) arrival[1], 1250, arrival[0]);
                    iterator.remove();
                }
            }
            for (var iterator = deliveries.iterator(); iterator.hasNext(); ) {
                var delivery = iterator.next();
                if ((long) delivery[0] <= clock.nanos()) {
                    controller.onTransportFeedback((TransportFeedback) delivery[1], clock.nanos());
                    iterator.remove();
                }
            }
            controller.onPacketSent(new SentPacket(sequence & 0xFFFF, 1250, clock.nanos(), Priority.VIDEO, false, 1,
                    sequence & 0xFFFF));
            arrivals.add(new long[]{clock.nanos() + 20 * MS, sequence & 0xFFFF});
            sequence++;
            if (t % (100 * MS) == 0) {
                messages.clear();
                generator.sendFeedback();
                held.addAll(messages);
                if (!swapPairs || held.size() >= 2) {
                    for (var index = held.size() - 1; index >= 0; index--) {
                        deliveries.add(new Object[]{clock.nanos() + 20 * MS, swapPairs ? held.get(index)
                                : held.get(held.size() - 1 - index)});
                    }
                    held.clear();
                }
            }
        }
        return controller.currentTarget().bitsPerSecond();
    }
}
