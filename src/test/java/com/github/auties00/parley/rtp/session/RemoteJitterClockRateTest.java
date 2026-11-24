package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.rtp.rtcp.ReceiverReport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Map;

import static com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.AUDIO;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.EXTENSIONS;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.payload;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/// RFC 3550 section 6.4.1: the interarrival jitter of a reception report is in timestamp units of the payload format
/// the source sends, so a send stream sending an alternative of another clock rate (PCMU at 8 kHz on an Opus stream
/// at 48 kHz) converts the jitter the peer reports with the clock rate of the alternative.
@DisplayName("remote jitter of a stream sending an alternative clock rate")
class RemoteJitterClockRateTest {
    @Test
    @DisplayName("converts the reported jitter with the clock rate of the payload type it sends")
    void remoteJitterInSendingClockRate() throws Exception {
        var pair = new RtpSessionTest.Pair();
        var stream = pair.left.createSendStream(SendStreamConfig.builder("v", 7, 111, 48_000).extensions(EXTENSIONS)
                .alternative(0, 8_000).build());
        var receiver = pair.right.createReceiveStream(ReceiveStreamConfig.builder(111, 48_000).payloadType(0, 8_000)
                .mid("v").extensions(EXTENSIONS).build());
        // PCMU packets every 20 ms (160 ticks at 8 kHz), arriving alternately 0 and 10 ms late
        for (var frame = 0; frame < 300; frame++) {
            stream.send(List.of(new PacketizedPayload(payload(frame), false,
                    Map.of())), 160L * frame, AUDIO, RtpSendStream.FrameInfo.DELTA, 0);
            pair.net.clock.advanceMillis(frame % 2 == 0 ? 10 : 30);
            pair.net.deliver();
            pair.left.tick();
            pair.right.tick();
            pair.net.deliver();
        }
        var reports = pair.net.right.sentRtcpOf(ReceiverReport.class).stream()
                .filter(report -> !report.reports().isEmpty()).toList();
        assertFalse(reports.isEmpty(), "no reception report");
        var reportedTicks = reports.getLast().reports().getFirst().jitter();
        var remote = stream.statistics().remote().orElseThrow();
        // The receiver's own estimate in seconds, and the same report block's value at 8 kHz
        var receiverJitter = receiver.statistics().jitter();
        var expected = Duration.ofNanos(reportedTicks * 1_000_000_000L / 8_000);
        assertEquals(expected, remote.jitter(), "remote jitter for " + reportedTicks + " ticks of PCMU; the receiver "
                + "measures " + receiverJitter);
    }
}
