package com.github.auties00.parley.cc;

import com.github.auties00.parley.rtp.rtcp.TransportFeedback;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority;
import com.github.auties00.parley.rtp.session.SentPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that [CongestionController#currentTarget()] carries the loss and round-trip time of the latest samples
/// also while the rate itself holds still.
@DisplayName("loss and round-trip time of the current target")
class TargetLossRatioStaleTest {
    private static final long MS = 1_000_000L;

    @Test
    @DisplayName("reports the loss and round-trip time of the last samples while the rate holds")
    void staleLoss() {
        var clock = new FakeClock(1_000 * MS);
        // start at the maximum, so neither estimate can move the rate: 1 lost in 12 is inside the 2% to 10% hold band
        var controller = new GoogleCongestionController(CongestionConfig.defaults()
                .withBitrates(30_000, 2_000_000, 2_000_000).withClock(clock), false);
        var messages = new ArrayList<TransportFeedback>();
        var generator = TransportFeedbackGenerator.create(2, clock, packet -> messages.add((TransportFeedback) packet));
        var arrivals = new ArrayList<long[]>();
        var deliveries = new ArrayList<Object[]>();
        var sequence = 0;
        // 2 Mbit/s for 10 s, 20 ms each way, every twelfth packet lost
        for (var t = 0L; t <= 10_000 * MS; t += 5 * MS) {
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
            if (sequence % 12 != 11) {
                arrivals.add(new long[]{clock.nanos() + 20 * MS, sequence & 0xFFFF});
            }
            sequence++;
            if (t % (100 * MS) == 0) {
                messages.clear();
                generator.sendFeedback();
                for (var message : messages) {
                    deliveries.add(new Object[]{clock.nanos() + 20 * MS, message});
                }
            }
        }
        var target = controller.currentTarget();
        assertTrue(controller.lossRatio() > 0.05, "loss of the last sample: " + controller.lossRatio());
        assertEquals(controller.lossRatio(), target.lossRatio(), "loss ratio of the target");
        assertTrue(target.rtt().compareTo(Duration.ofMillis(200)) < 0, "round-trip time of the target: " + target.rtt());
    }
}
