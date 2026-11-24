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
import static org.junit.jupiter.api.Assertions.assertTrue;

/// RFC 3550 section 6.4.1: the RTP timestamp of a sender report corresponds to the same instant as its NTP timestamp,
/// in the units of the data packets' timestamps, so two sender reports of one source advance their RTP timestamps by
/// the wall time between them. A forwarding stream anchors its sender report clock on the newest packet it forwarded,
/// so a source packet reordered upstream must not move the anchor back to its older timestamp, which would step the
/// RTP timestamp of the next report back against the previous one while the NTP timestamp moves forward.
@DisplayName("sender report of a forwarding stream after a reordered packet")
class ForwardedLatePacketSenderReportTest {
    private static final long SOURCE_SSRC = 9999;

    private static RtpPacket source(int sequence, long timestamp) throws Exception {
        var bytes = RtpPacketWriter.into(ByteBuffer.allocate(64)).payloadType(111).sequence(sequence)
                .timestamp(timestamp).ssrc(SOURCE_SSRC).payload(ByteBuffer.wrap(new byte[]{1, 2, 3})).finish();
        return RtpPacket.parse(bytes).copy();
    }

    @Test
    @DisplayName("keeps the sender report clock moving forward when a forwarded packet arrives out of order")
    void senderReportClockAfterLatePacket() throws Exception {
        var net = new TestNetwork();
        var session = net.session(net.left, 10).build();
        var stream = session.createSendStream(SendStreamConfig.builder("a", 7, 111, 48_000).build());
        // 20 ms Opus packets: 960 ticks apart at 48 kHz
        var sequence = 100;
        var timestamp = 50_000L;
        stream.forward(source(sequence, timestamp), 111, Map.of(), true, net.clock.nanos());
        for (var index = 1; index < 40; index++) {
            net.clock.advanceMillis(20);
            stream.forward(source(sequence + index, timestamp + 960L * index), 111, Map.of(), false,
                    net.clock.nanos());
            session.tick();
        }
        var first = lastSenderReport(net);
        assertNotNull(first, "no sender report while forwarding");
        // The next two source packets: 141 arrives on time, 140 after it, 5 ms later
        net.clock.advanceMillis(40);
        stream.forward(source(sequence + 41, timestamp + 960L * 41), 111, Map.of(), false, net.clock.nanos());
        net.clock.advanceMillis(5);
        stream.forward(source(sequence + 40, timestamp + 960L * 40), 111, Map.of(), false, net.clock.nanos());
        // Nothing more is forwarded until the next sender report
        SenderReport second = null;
        for (var step = 0; step < 400 && second == null; step++) {
            net.clock.advanceMillis(5);
            session.tick();
            var last = lastSenderReport(net);
            if (last != first) {
                second = last;
            }
        }
        assertNotNull(second, "no second sender report");
        var ntpNanos = Duration.between(NtpTime.toInstant(first.ntpTimestamp()),
                NtpTime.toInstant(second.ntpTimestamp())).toNanos();
        var ntpTicks = ntpNanos * 48 / 1_000_000;
        var rtpTicks = (second.rtpTimestamp() - first.rtpTimestamp()) & 0xFFFFFFFFL;
        assertTrue(ntpTicks > 0, "the reports are apart in time");
        assertEquals(ntpTicks, rtpTicks, 48, "RTP ticks between two sender reports "
                + ntpNanos / 1_000_000 + " ms apart (NTP says " + ntpTicks + " ticks at 48 kHz)");
    }

    private static SenderReport lastSenderReport(TestNetwork net) {
        var reports = net.left.sentRtcpOf(SenderReport.class);
        return reports.isEmpty() ? null : reports.getLast();
    }
}
