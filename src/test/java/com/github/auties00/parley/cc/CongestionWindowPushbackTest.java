package com.github.auties00.parley.cc;

import com.github.auties00.parley.rtp.rtcp.TransportFeedback;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority;
import com.github.auties00.parley.rtp.session.SentPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the congestion window pushback between feedback messages: while the window holds the pacer and no
/// feedback arrives (late or lost), the reported target must still fall with the window's fill.
@DisplayName("congestion window pushback")
class CongestionWindowPushbackTest {
    private static final long MS = 1_000_000L;

    @Test
    @DisplayName("lowers the reported target while the window stays full between feedback messages")
    void pushback() {
        var clock = new FakeClock(1_000 * MS);
        List<TargetBitrate> targets = new ArrayList<>();
        var controller = new GoogleCongestionController(CongestionConfig.defaults().withClock(clock)
                .withTargetListener(targets::add), false);
        var start = controller.currentTarget().bitsPerSecond();
        for (var sequence = 0; sequence < 10; sequence++) {
            controller.onPacketSent(new SentPacket(sequence, 1000, clock.nanos(), Priority.VIDEO, false, 1, sequence));
        }
        var results = new ArrayList<TransportFeedback.PacketResult>();
        for (var sequence = 0; sequence < 10; sequence++) {
            results.add(TransportFeedback.PacketResult.received(sequence, sequence == 0 ? 0 : 1000));
        }
        clock.advanceMillis(20);
        controller.onTransportFeedback(new TransportFeedback(2, 1, 0, 16, 0, results), clock.nanos());
        assertEquals(start, controller.currentTarget().bitsPerSecond());
        // 1.5 s at the target with no feedback (lost or late), within the 2 s the window applies for
        for (var sequence = 10; sequence < 160; sequence++) {
            clock.advanceMillis(10);
            controller.onPacketSent(new SentPacket(sequence, 1200, clock.nanos(), Priority.VIDEO, false, 1, sequence));
        }
        assertTrue(controller.pacer().isCongested(), "in flight: " + controller.bytesInFlight());
        var target = controller.currentTarget().bitsPerSecond();
        assertTrue(target < start, "the window held the pacer for 1.5 s with " + controller.bytesInFlight()
                + " bytes in flight, but the reported target stayed at " + target + " bps (start " + start
                + " bps); targets told: " + targets.size());
    }
}
