package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.rtcp.ReceiverReport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// RFC 3550 appendix A.8 estimates the interarrival jitter from the difference of successive transit times, arrival
/// and RTP timestamp both in the units of the stream's clock. A receive stream that negotiated payload types of
/// several clock rates (Opus at 48 kHz beside PCMU at 8 kHz) converts each arrival at the clock rate of the packet,
/// counted from the first packet of the source: when the source switches to the other rate, the arrival times of
/// the packets before and after the switch are in different units, the transit jumps by the time elapsed since the
/// first packet times the difference of the rates, and the jitter the stream reports, and its reception reports
/// carry, jumps to seconds on a network that delays every packet alike.
@DisplayName("jitter across a switch of clock rate")
class JitterClockRateSwitchTest {
    private static ByteBuffer rtp(int payloadType, int sequence, long timestamp) {
        return RtpPacketWriter.into(ByteBuffer.allocate(64)).payloadType(payloadType).sequence(sequence & 0xFFFF)
                .timestamp(timestamp & 0xFFFFFFFFL).ssrc(500).payload(ByteBuffer.wrap(new byte[]{1, 2, 3}))
                .finish();
    }

    @Test
    @DisplayName("keeps the jitter near zero when a perfectly timed source switches from Opus to PCMU")
    void jitterAfterSwitch() {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).build();
        var stream = session.createReceiveStream(ReceiveStreamConfig.builder(111, 48_000).payloadType(0, 8_000)
                .ssrc(500).build());
        var sequence = 1000;
        var timestamp = 123_456_789L;
        // Ten seconds of Opus, one packet every 20 ms
        for (var packet = 0; packet < 500; packet++) {
            net.right.rtpReceiver.receive(rtp(111, sequence++, timestamp), net.clock.nanos());
            timestamp += 960;
            net.clock.advanceMillis(20);
        }
        var beforeSwitch = stream.statistics().jitter();
        // Then PCMU on the same timestamp line, one packet every 20 ms
        var worst = Duration.ZERO;
        for (var packet = 0; packet < 50; packet++) {
            net.right.rtpReceiver.receive(rtp(0, sequence++, timestamp), net.clock.nanos());
            timestamp += 160;
            net.clock.advanceMillis(20);
            var jitter = stream.statistics().jitter();
            if (jitter.compareTo(worst) > 0) {
                worst = jitter;
            }
        }
        session.tick();
        net.clock.advanceMillis(1500);
        session.tick();
        var reported = net.right.sentRtcpOf(ReceiverReport.class).stream()
                .flatMap(report -> report.reports().stream()).mapToLong(block -> block.jitter()).max().orElse(-1);
        assertTrue(worst.compareTo(Duration.ofMillis(5)) < 0, "jitter after the switch reached " + worst
                + " (it was " + beforeSwitch + " before it) with every packet on time; the reception report carried "
                + reported + " timestamp units");
    }
}
