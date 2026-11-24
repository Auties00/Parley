package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.extension.Mid;
import com.github.auties00.parley.rtp.rtcp.Bye;
import com.github.auties00.parley.rtp.rtcp.ReceiverReport;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Optional;

import static com.github.auties00.parley.rtp.session.RtpSessionTest.EXTENSIONS;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.videoReceiver;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// RFC 3550 6.4: an SR or RR carries one reception report block for each source from which RTP data packets were
/// received since the last report, so a source that said BYE and went silent is no longer reported.
@DisplayName("reception reports for a source that left")
class StaleReceptionReportTest {
    @Test
    @DisplayName("stops reporting a source after its BYE and a minute of silence")
    void stopsReportingDepartedSource() {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).extensions(EXTENSIONS).build();
        session.createReceiveStream(videoReceiver().build());
        for (var sequence = 0; sequence < 10; sequence++) {
            net.clock.advanceMillis(20);
            var packet = RtpPacketWriter.into(ByteBuffer.allocate(64)).ssrc(100).payloadType(96).sequence(sequence)
                    .timestamp(3000L * sequence).extension(1, new Mid("v").encode())
                    .payload(ByteBuffer.wrap(new byte[]{1})).finish();
            net.right.rtpReceiver.receive(packet, net.clock.nanos());
        }
        net.clock.advanceMillis(3_000);
        session.tick();
        assertTrue(reportsSource(net, 100), "the active source is reported");
        net.right.rtcpReceiver.receive(RtcpPacket.encodeCompound(List.of(new ReceiverReport(100, List.of()),
                new Bye(List.of(100L), Optional.empty())), 0), net.clock.nanos());
        for (var second = 0; second < 60; second++) {
            net.clock.advanceMillis(1_000);
            session.tick();
        }
        net.right.sentRtcp.clear();
        for (var second = 0; second < 10; second++) {
            net.clock.advanceMillis(1_000);
            session.tick();
        }
        assertFalse(net.right.sentRtcpOf(ReceiverReport.class).isEmpty(), "regular reports go on");
        assertFalse(reportsSource(net, 100), "a report block for SSRC 100, which left a minute ago, in "
                + net.right.sentRtcp);
    }

    private static boolean reportsSource(TestNetwork net, long ssrc) {
        return net.right.sentRtcpOf(ReceiverReport.class).stream()
                .anyMatch(report -> report.reports().stream().anyMatch(block -> block.ssrc() == ssrc));
    }
}
