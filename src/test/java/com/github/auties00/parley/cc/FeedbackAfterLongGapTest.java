package com.github.auties00.parley.cc;

import com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import com.github.auties00.parley.rtp.rtcp.TransportFeedback;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers both feedback generators after the sender's sequence numbers jump more than half the 16-bit space past
/// the reported range, which unwraps behind it: the window starts over instead of every packet being taken for a
/// too-late one.
class FeedbackAfterLongGapTest {
    private static final long MS = 1_000_000L;

    @Test
    @DisplayName("transport-wide feedback reports the packets that arrive 40,000 numbers after the reported ones")
    void transportWide() {
        var clock = new FakeClock(1_000 * MS);
        var out = new ArrayList<RtcpPacket>();
        var generator = TransportFeedbackGenerator.create(1, clock, out::add);
        for (var sequence = 0; sequence < 100; sequence++) {
            generator.onPacketReceived(0x1234, sequence, 1_000, clock.nanos() + sequence * MS);
        }
        clock.advanceMillis(200);
        generator.sendFeedback();
        out.clear();
        for (var index = 0; index < 2_000; index++) {
            generator.onPacketReceived(0x1234, (40_000 + index) & 0xFFFF, 1_000, clock.nanos() + index * MS);
        }
        clock.advanceMillis(2_100);
        generator.sendFeedback();
        long received = out.stream().mapToLong(packet -> ((TransportFeedback) packet).results().stream()
                .filter(result -> result.receiveDeltaMicros().isPresent()).count()).sum();
        assertTrue(received >= 2_000, "2000 packets arrived after the gap, the feedback reported " + received
                + " of them received (" + out.size() + " messages)");
    }

    @Test
    @DisplayName("RFC 8888 feedback reports the packets that arrive 40,000 numbers after the reported ones")
    void congestionControlFeedback() {
        var clock = new FakeClock(1_000 * MS);
        var out = new ArrayList<RtcpPacket>();
        var generator = CongestionControlFeedbackGenerator.create(1, clock, out::add, Duration.ofMillis(100));
        for (var sequence = 0; sequence < 100; sequence++) {
            generator.onPacketReceived(0x1234, sequence, clock.nanos() + sequence * MS);
        }
        clock.advanceMillis(200);
        generator.sendFeedback();
        out.clear();
        for (var index = 0; index < 2_000; index++) {
            generator.onPacketReceived(0x1234, (40_000 + index) & 0xFFFF, clock.nanos() + index * MS);
        }
        clock.advanceMillis(2_100);
        generator.sendFeedback();
        long received = out.stream().flatMap(packet -> ((CongestionControlFeedback) packet).reports().stream())
                .flatMap(report -> report.metrics().stream()).filter(CongestionControlFeedback.Metric::received).count();
        assertTrue(received >= 2_000, "2000 packets arrived after the gap, the feedback reported " + received
                + " of them received (" + out.size() + " messages)");
    }
}
