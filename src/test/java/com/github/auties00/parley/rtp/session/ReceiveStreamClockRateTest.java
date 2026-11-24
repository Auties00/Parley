package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import com.github.auties00.parley.rtp.rtcp.SenderReport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.ByteBuffer;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the clock a receive stream reads its timestamps in when its m-section negotiates payload types of several
/// rates, as an audio section offering Opus at 48 kHz beside G.722, PCMU, PCMA and telephone events at 8 kHz does.
@DisplayName("receive stream clock rate")
class ReceiveStreamClockRateTest {
    private static final long SSRC = 4242;

    // The audio m-section a browser offers: Opus first, then the 8 kHz codecs and both telephone events. The same
    // contents in another order give the same Map.copyOf iteration, so one of the two orders always failed.
    private static ReceiveStreamConfig audio(boolean opusFirst) {
        var builder = opusFirst ? ReceiveStreamConfig.builder(111, 48_000).payloadType(0, 8_000)
                : ReceiveStreamConfig.builder(0, 8_000).payloadType(111, 48_000);
        return builder.payloadType(9, 8_000).payloadType(8, 8_000).payloadType(13, 8_000)
                .payloadType(110, 48_000).payloadType(126, 8_000).ssrc(SSRC).build();
    }

    @Test
    @DisplayName("keeps the payload types in the order they were given")
    void keepsOrder() {
        assertEquals(List.of(111, 0, 9, 8, 13, 110, 126), List.copyOf(audio(true).payloadTypes().keySet()));
        assertEquals(List.of(0, 111, 9, 8, 13, 110, 126), List.copyOf(audio(false).payloadTypes().keySet()));
    }

    @ParameterizedTest(name = "first payload type {0}, receiving {1} at {2} Hz")
    @CsvSource({"opus, 0, 8000", "opus, 111, 48000", "pcmu, 0, 8000", "pcmu, 111, 48000"})
    @DisplayName("converts jitter and sender reports with the rate of the payload type it receives")
    void receivedRate(String first, int payloadType, int clockRate) {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).build();
        var stream = session.createReceiveStream(audio(first.equals("opus")));
        stream.setPacketReceiver(packet -> { });
        var ticks = clockRate / 50;
        for (var sequence = 0; sequence < 200; sequence++) {
            // 20 ms packets arriving alternately 10 ms early and 10 ms late: every transit difference is 10 ms,
            // so the RFC 3550 estimate converges to 10 ms whatever the clock.
            net.clock.advanceMillis(sequence % 2 == 0 ? 10 : 30);
            var packet = RtpPacketWriter.into(ByteBuffer.allocate(64)).ssrc(SSRC).payloadType(payloadType)
                    .sequence(sequence).timestamp((long) ticks * sequence).payload(ByteBuffer.wrap(new byte[]{1}))
                    .finish();
            net.right.rtpReceiver.receive(packet, net.clock.nanos());
        }
        var jitter = stream.statistics().jitter().toNanos() / 1e6;
        assertTrue(jitter > 8 && jitter < 12, "jitter in milliseconds: " + jitter);
        var report = new SenderReport(SSRC, 0x1234_5678_0000_0000L, 1000, 200, 200, List.of());
        net.right.rtcpReceiver.receive(RtcpPacket.encodeCompound(List.of(report), 0), net.clock.nanos());
        var mapping = stream.senderClock().orElseThrow();
        assertEquals(clockRate, mapping.clockRate());
        assertEquals(1_000_000_000L, mapping.senderTimeOf(1000 + clockRate).toEpochMilli() * 1_000_000L
                - mapping.senderTimeOf(1000).toEpochMilli() * 1_000_000L, "one second of samples is one second");
    }
}
