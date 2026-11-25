package com.github.auties00.parley.cc;

import com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.time.InstantSource;
import java.util.ArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Regression test for the RFC 8888 feedback amplification: a peer that advances its sequence numbers by just under
/// `MAX_WINDOW` between two feedback rounds must not draw a not-received metric for every skipped number.
@DisplayName("RFC 8888 feedback amplification")
class CongestionFeedbackAmplificationTest {
    private static final long MS = 1_000_000L;

    @Test
    @DisplayName("sends at most an MTU of RFC 8888 feedback per RTP packet of a peer that jumps its sequence numbers")
    void ccfb() {
        var clock = new FakeClock(5_000 * MS);
        InstantSource wall = () -> Instant.ofEpochSecond(1_700_000_000L).plusNanos(clock.nanos());
        var sent = new ArrayList<RtcpPacket>();
        var generator = CongestionControlFeedbackGenerator.create(1, clock, wall, sent::add, Duration.ofMillis(100));
        var ssrcs = 64;
        var sequences = new int[ssrcs];
        long received = 0;
        long reportedReceived = 0;
        long feedbackBytes = 0;
        // five seconds of one 16383-numbers-later packet per SSRC per feedback round: 640 packets a second
        for (var round = 0; round < 50; round++) {
            for (var ssrc = 0; ssrc < ssrcs; ssrc++) {
                sequences[ssrc] = (sequences[ssrc] + CongestionControlFeedbackGenerator.MAX_WINDOW - 1) & 0xFFFF;
                generator.onPacketReceived(1_000 + ssrc, sequences[ssrc], clock.nanos());
                received++;
            }
            clock.set(clock.nanos() + 100 * MS);
            generator.sendFeedback();
            for (var packet : sent) {
                var feedback = (CongestionControlFeedback) packet;
                feedbackBytes += feedback.encodedLength();
                for (var report : feedback.reports()) {
                    for (var metric : report.metrics()) {
                        if (metric.received()) {
                            reportedReceived++;
                        }
                    }
                }
            }
            sent.clear();
        }
        assertEquals(received, reportedReceived);
        assertTrue(feedbackBytes <= 1_500 * received, received + " RTP packets in five seconds drew " + feedbackBytes
                + " bytes of RFC 8888 feedback (" + feedbackBytes / received + " bytes per packet)");
    }
}
