package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.rtcp.SenderReport;
import com.github.auties00.parley.rtp.rtcp.SourceDescription;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.VIDEO;
import static com.github.auties00.parley.rtp.session.RtpSessionMembershipTest.rtcp;
import static com.github.auties00.parley.rtp.session.RtpSessionMembershipTest.rtp;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.VIDEO_SSRC;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.payload;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.video;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.videoReceiver;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the MID and RID items of the RTCP source description (RFC 8843 section 15, RFC 8852 section 3): a session
/// sends them for the media SSRC of its send streams, and routes a remote SSRC by them when nothing else has.
@DisplayName("SDES MID and RID items")
class SdesIdentifierTest {
    /// Sends one frame from `stream` and runs the timers of `session` until its regular report is out.
    private static List<SourceDescription.Chunk> reportedChunks(TestNetwork net, TestNetwork.Endpoint endpoint,
                                                                RtpSession session, List<RtpSendStream> streams)
            throws Exception {
        for (var stream : streams) {
            stream.send(List.of(PacketizedPayload.of(payload(1), true)), 3000, VIDEO,
                    RtpSendStream.FrameInfo.ofKeyFrame(640, 360), 96);
        }
        for (var round = 0; round < 100 && endpoint.sentRtcpOf(SenderReport.class).isEmpty(); round++) {
            net.clock.advanceMillis(100);
            session.tick();
        }
        assertFalse(endpoint.sentRtcpOf(SenderReport.class).isEmpty(), "no regular report was sent");
        var chunks = new ArrayList<SourceDescription.Chunk>();
        for (var description : endpoint.sentRtcpOf(SourceDescription.class)) {
            chunks.addAll(description.chunks());
        }
        return chunks;
    }

    @Test
    @DisplayName("the regular report describes a send stream's SSRC with its MID and RID beside the CNAME")
    void sendsIdentifiers() throws Exception {
        var pair = new RtpSessionTest.Pair();
        var stream = pair.left.createSendStream(video().rid("h").build());
        var chunks = reportedChunks(pair.net, pair.net.left, pair.left, List.of(stream));
        var chunk = chunks.stream().filter(candidate -> candidate.ssrc() == VIDEO_SSRC).findFirst().orElseThrow();
        assertEquals(Optional.of("left"), chunk.find(SourceDescription.Item.CNAME));
        assertEquals(Optional.of("v"), chunk.find(SourceDescription.Item.MID));
        assertEquals(Optional.of("h"), chunk.find(SourceDescription.Item.RTP_STREAM_ID));
    }

    @Test
    @DisplayName("the identifiers are left out when the report would not fit one packet with them")
    void identifiersWithinBudget() throws Exception {
        var net = new TestNetwork();
        var session = net.session(net.left, 10).build();
        var streams = new ArrayList<RtpSendStream>();
        for (var index = 0; index < 20; index++) {
            streams.add(session.createSendStream(SendStreamConfig.builder("m".repeat(200) + index, 5000 + index, 96,
                    90_000).build()));
        }
        var chunks = reportedChunks(net, net.left, session, streams);
        assertEquals(20, chunks.size());
        for (var chunk : chunks) {
            assertEquals(Optional.of("left"), chunk.find(SourceDescription.Item.CNAME));
            assertTrue(chunk.find(SourceDescription.Item.MID).isEmpty(), "a MID item in an oversized description");
        }
    }

    @Test
    @DisplayName("a MID item routes an SSRC nothing else identifies, and never replaces a binding")
    void receivesMid() throws Exception {
        var pair = new RtpSessionTest.Pair();
        var first = new ArrayList<RtpPacket>();
        var second = new ArrayList<RtpPacket>();
        pair.right.createReceiveStream(videoReceiver().mid("a").build())
                .setPacketReceiver(packet -> first.add(packet.copy()));
        pair.right.createReceiveStream(videoReceiver().mid("b").build())
                .setPacketReceiver(packet -> second.add(packet.copy()));
        var now = pair.net.clock.nanos();
        // Payload type 96 belongs to both sections and the packet carries no MID, so nothing routes it.
        pair.net.right.rtpReceiver.receive(rtp(777, 1), now);
        assertTrue(first.isEmpty() && second.isEmpty());
        pair.net.right.rtcpReceiver.receive(rtcp(new SenderReport(777, 0x1234_5678_0000_0000L, 3000, 1, 3,
                List.of()), new SourceDescription(List.of(new SourceDescription.Chunk(777, List.of(
                SourceDescription.Item.cname("peer"), SourceDescription.Item.mid("b")))))), now);
        pair.net.right.rtpReceiver.receive(rtp(777, 2), now);
        assertTrue(first.isEmpty());
        assertEquals(1, second.size(), "the SSRC is routed to the section its MID item names");
        pair.net.right.rtcpReceiver.receive(rtcp(new SenderReport(777, 0x1234_5679_0000_0000L, 6000, 2, 6,
                List.of()), new SourceDescription(List.of(new SourceDescription.Chunk(777, List.of(
                SourceDescription.Item.cname("peer"), SourceDescription.Item.mid("a")))))), now);
        pair.net.right.rtpReceiver.receive(rtp(777, 3), now);
        assertTrue(first.isEmpty(), "a later item does not move a bound SSRC");
        assertEquals(2, second.size());
    }
}
