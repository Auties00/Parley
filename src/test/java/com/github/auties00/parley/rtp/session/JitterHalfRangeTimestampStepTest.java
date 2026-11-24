package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacketWriter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The interarrival jitter of RFC 3550 appendix A.8 is a running mean of absolute transit differences, so it is never
/// negative. A sender whose RTP timestamp steps by exactly half the timestamp space between two packets that arrive in
/// one tick of the media clock makes the difference `-2^31`, whose absolute value does not fit an `int`.
@DisplayName("interarrival jitter after a timestamp step of 2^31")
class JitterHalfRangeTimestampStepTest {
    private static final long SSRC = 4242;

    @Test
    @DisplayName("the receive stream's jitter is not negative")
    void statisticsJitter() {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).build();
        var stream = session.createReceiveStream(ReceiveStreamConfig.builder(0, 8_000).ssrc(SSRC).build());
        stream.setPacketReceiver(packet -> { });
        // two PCMU packets sent back to back, which arrive within one 125 microsecond tick of the 8 kHz clock
        for (var sequence = 0; sequence < 2; sequence++) {
            var packet = RtpPacketWriter.into(ByteBuffer.allocate(64)).ssrc(SSRC).payloadType(0)
                    .sequence(sequence).timestamp(sequence == 0 ? 160 : 160 + 0x8000_0000L)
                    .payload(ByteBuffer.wrap(new byte[]{1})).finish();
            net.right.rtpReceiver.receive(packet, net.clock.nanos());
        }
        var jitter = stream.statistics().jitter();
        assertFalse(jitter.isNegative(), "the stream reports an interarrival jitter of " + jitter);
    }

    @Test
    @DisplayName("the reception report block carries a jitter the estimator can have reached")
    void reportedJitter() {
        var statistics = new ReceptionStatistics();
        statistics.update(0, 160, 1_000_000_000L, 8_000);
        statistics.update(1, 160 + 0x8000_0000L, 1_000_000_000L, 8_000);
        assertTrue(statistics.jitter() >= 0, "jitter in timestamp units: " + statistics.jitter());
        var block = statistics.report(SSRC, 0, 0, 1_000_000_000L);
        // one difference of at most 2^31 moves the estimate by a sixteenth of it
        assertTrue(block.jitter() <= 0x8000_0000L >> 4, "jitter in the report block: " + block.jitter());
    }
}
