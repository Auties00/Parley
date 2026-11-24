package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.NtpTime;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.rtcp.SenderReport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/// A forwarding stream that forwards an alternative payload type of another clock rate (PCMU at 8 kHz on a stream
/// negotiated with Opus at 48 kHz, as from a gateway publisher) moves its timestamp clock at the forwarded payload
/// type's rate: the RTP timestamp of a sender report is in the units of the data packets (RFC 3550 section 6.4.1),
/// and the timestamp gap of a source switch spans the time between the two sources' packets.
@DisplayName("forwarding an alternative payload type of another clock rate")
class ForwardedAlternativeClockRateSenderReportTest {
    private static RtpPacket source(int sequence, long timestamp) throws Exception {
        return source(9999, sequence, timestamp);
    }

    private static RtpPacket source(long ssrc, int sequence, long timestamp) throws Exception {
        var bytes = RtpPacketWriter.into(ByteBuffer.allocate(256)).payloadType(0).sequence(sequence)
                .timestamp(timestamp).ssrc(ssrc).payload(ByteBuffer.wrap(new byte[160])).finish();
        return RtpPacket.parse(bytes).copy();
    }

    @Test
    @DisplayName("extrapolates the sender report's RTP timestamp at the forwarded payload type's clock rate")
    void pcmuClockRate() throws Exception {
        var net = new TestNetwork();
        var session = net.session(net.left, 10).build();
        var stream = session.createSendStream(SendStreamConfig.builder("a", 7, 111, 48_000)
                .alternative(0, 8_000).build());
        var timestamp = 50_000L;
        RtpPacket lastSent = null;
        for (var index = 0; index < 20; index++) {
            stream.forward(source(100 + index, timestamp + 160L * index), 0, Map.of(), index == 0,
                    net.clock.nanos());
            lastSent = net.left.sentRtp.getLast();
            net.clock.advanceMillis(20);
        }
        var lastSentNanos = net.clock.nanos() - 20_000_000L;
        // nothing more is forwarded; the next regular report describes the present
        SenderReport report = null;
        var before = net.left.sentRtcpOf(SenderReport.class).size();
        for (var step = 0; step < 400 && report == null; step++) {
            net.clock.advanceMillis(5);
            session.tick();
            var reports = net.left.sentRtcpOf(SenderReport.class);
            if (reports.size() > before && net.clock.nanos() - lastSentNanos > 200_000_000L) {
                report = reports.getLast();
            }
        }
        assertNotNull(report, "no sender report");
        var elapsed = Duration.between(net.clock.instant().minusNanos(net.clock.nanos() - lastSentNanos),
                NtpTime.toInstant(report.ntpTimestamp())).toNanos();
        var expected = (lastSent.timestamp() + elapsed * 8_000 / 1_000_000_000L) & 0xFFFFFFFFL;
        assertEquals(expected, report.rtpTimestamp(), 8, "RTP timestamp of a sender report " + elapsed / 1_000_000
                + " ms after the last PCMU packet (timestamp " + lastSent.timestamp() + ")");
    }

    @Test
    @DisplayName("spans a source switch at the forwarded payload type's clock rate")
    void pcmuSourceSwitch() throws Exception {
        var net = new TestNetwork();
        var session = net.session(net.left, 10).build();
        var stream = session.createSendStream(SendStreamConfig.builder("a", 7, 111, 48_000)
                .alternative(0, 8_000).build());
        for (var index = 0; index < 10; index++) {
            stream.forward(source(1111, 100 + index, 50_000L + 160L * index), 0, Map.of(), index == 0,
                    net.clock.nanos());
            net.clock.advanceMillis(20);
        }
        var last = net.left.sentRtp.getLast().timestamp();
        // the next source starts 100 ms after the last packet of the first one, 800 ticks at 8 kHz
        net.clock.advanceMillis(80);
        stream.forward(source(2222, 7_000, 3_000_000L), 0, Map.of(), true, net.clock.nanos());
        var first = net.left.sentRtp.getLast().timestamp();
        assertEquals(800, (first - last) & 0xFFFFFFFFL, "timestamp gap of the source switch");
    }
}
