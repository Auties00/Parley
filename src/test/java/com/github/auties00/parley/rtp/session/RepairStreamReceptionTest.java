package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.rtcp.ReceiverReport;
import com.github.auties00.parley.rtp.rtcp.ReceptionReport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.VIDEO;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.Pair;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.RTX_SSRC;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.VIDEO_SSRC;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.payload;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.send;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.valueOf;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.video;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.videoReceiver;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers what a receive stream reports about the repair streams of its source, RTX and FlexFEC: their own reception
/// report blocks, and retransmissions counted among the packets received as webrtc-stats counts them.
@DisplayName("repair stream reception")
class RepairStreamReceptionTest {
    private static final long FEC_SSRC = 3333;

    /// Sends ten single-packet frames with packets 3 and 6 lost on the way, then lets a NACK bring them back on RTX.
    private static RtpReceiveStream retransmitted(Pair pair, RtpSendStream[] sender) throws Exception {
        var stream = pair.left.createSendStream(video().rtx(RTX_SSRC, 97)
                .feedback(Set.of(FeedbackMechanism.NACK)).build());
        sender[0] = stream;
        var rx = pair.receive(videoReceiver().rtxPayloadType(97, 96).feedback(Set.of(FeedbackMechanism.NACK)).build());
        pair.net.left.dropRtp = packet -> packet.ssrc() == VIDEO_SSRC && (valueOf(packet) == 3 || valueOf(packet) == 6);
        for (var i = 0; i < 10; i++) {
            send(stream, List.of(payload(i)), 3000L * i, true, Map.of(), VIDEO);
            pair.net.deliver();
        }
        pair.net.deliver();
        pair.net.deliver();
        return rx;
    }

    private static List<ReceptionReport> lastReportBlocks(Pair pair) {
        pair.net.clock.advanceMillis(2_000);
        pair.right.tick();
        var blocks = new ArrayList<ReceptionReport>();
        for (var packet : pair.net.right.sentRtcp.getLast()) {
            if (packet instanceof ReceiverReport report) {
                blocks.addAll(report.reports());
            }
        }
        return blocks;
    }

    @Test
    @DisplayName("reports the RTX SSRC in its own block beside the media SSRC (RFC 4588 section 8)")
    void rtxBlock() throws Exception {
        var pair = new Pair();
        retransmitted(pair, new RtpSendStream[1]);
        var blocks = lastReportBlocks(pair);
        var ssrcs = blocks.stream().map(ReceptionReport::ssrc).toList();
        assertTrue(ssrcs.contains(VIDEO_SSRC), "the media block: " + ssrcs);
        assertTrue(ssrcs.contains(RTX_SSRC), "the RTX block: " + ssrcs);
        var rtx = blocks.stream().filter(block -> block.ssrc() == RTX_SSRC).findFirst().orElseThrow();
        assertEquals(0, rtx.cumulativeLost(), "both retransmissions arrived");
    }

    @Test
    @DisplayName("reports the FlexFEC SSRC in its own block beside the media SSRC")
    void flexfecBlock() throws Exception {
        var pair = new Pair();
        var stream = pair.left.createSendStream(video().fec(new FecConfig.Flexfec(98, FEC_SSRC, false, 50)).build());
        pair.receive(videoReceiver().fec(new FecConfig.Flexfec(98, FEC_SSRC, false, 0)).build());
        for (var frame = 0; frame < 3; frame++) {
            var payloads = new ArrayList<ByteBuffer>();
            for (var i = 0; i < 4; i++) {
                payloads.add(payload(frame * 4 + i));
            }
            send(stream, payloads, 3000L * frame, true, Map.of(), VIDEO);
            pair.net.deliver();
        }
        assertTrue(pair.net.left.sentRtp.stream().anyMatch(packet -> packet.ssrc() == FEC_SSRC));
        var ssrcs = lastReportBlocks(pair).stream().map(ReceptionReport::ssrc).toList();
        assertTrue(ssrcs.contains(VIDEO_SSRC) && ssrcs.contains(FEC_SSRC), "media and FlexFEC blocks: " + ssrcs);
    }

    @Test
    @DisplayName("counts RTX retransmissions among the packets and bytes received, so they add up to what was sent")
    void rtxCounted() throws Exception {
        var pair = new Pair();
        var sender = new RtpSendStream[1];
        var rx = retransmitted(pair, sender);
        var received = rx.statistics();
        assertEquals(2, received.retransmittedPacketsReceived());
        assertTrue(received.retransmittedPacketsReceived() <= received.packetsReceived(),
                "retransmissions are a subset of the packets received");
        var sent = sender[0].statistics();
        assertEquals(sent.packetsSent() - 2, received.packetsReceived(),
                "every packet sent but the two lost ones, retransmissions included");
        assertEquals(8L * 3 + 2L * (2 + 3), received.bytesReceived(),
                "the payloads of the eight media and two RTX packets, original sequence numbers included");
        assertEquals(sent.bytesSent() - 2L * 3, received.bytesReceived(), "the bytes sent but the two lost payloads");
    }
}
