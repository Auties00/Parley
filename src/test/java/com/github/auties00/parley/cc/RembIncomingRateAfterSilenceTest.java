package com.github.auties00.parley.cc;

import com.github.auties00.parley.rtp.rtcp.Remb;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// A sender streams 2 Mbit/s for 5 s over a 3 Mbit/s link, pauses for 3 s, and resumes at 2 Mbit/s over a link that
/// now carries 1.8 Mbit/s, so the queue grows and the receive-side estimator detects over-use.
@DisplayName("REMB generator over-use right after a pause in the incoming stream")
class RembIncomingRateAfterSilenceTest {
    private static final long MS = 1_000_000L;

    @Test
    @DisplayName("decreases from the rate the receiver actually gets, not from the bytes of the part of a second since "
            + "the pause")
    void overuseAfterPause() {
        var clock = new FakeClock(1_000 * MS);
        var sent = new ArrayList<RtcpPacket>();
        var generator = RembGenerator.create(1, clock, sent::add);
        var sendNanos = clock.nanos();
        var lastArrival = 0L;
        for (var phase = 0; phase < 2; phase++) {
            var capacity = phase == 0 ? 3_000_000L : 1_800_000L;
            var end = sendNanos + (phase == 0 ? 5_000 : 1_500) * MS;
            while (sendNanos < end) {
                var arrival = Math.max(lastArrival + 1_200L * 8 * 1_000_000_000L / capacity, sendNanos + 20 * MS);
                lastArrival = arrival;
                clock.set(arrival);
                var absSendTime = (int) ((sendNanos << 18) / 1_000_000_000L) & 0xFFFFFF;
                generator.onPacketReceived(5, absSendTime, 1_200, arrival);
                // 1,200-byte packets every 4.8 ms: 2 Mbit/s
                sendNanos += 4_800_000L;
            }
            if (phase == 0) {
                sendNanos += 3_000 * MS;
            }
        }
        var incoming = generator.incomingBitrate();
        var estimate = generator.currentEstimate().orElseThrow();
        var lastRemb = ((Remb) sent.getLast()).bitrateBps();
        assertTrue(estimate >= incoming / 2, "estimate " + estimate + " bps (last REMB " + lastRemb
                + " bps) while the receiver gets " + incoming + " bps");
    }
}
