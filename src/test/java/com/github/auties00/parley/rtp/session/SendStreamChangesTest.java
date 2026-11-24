package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.rtp.rtcp.Bye;
import com.github.auties00.parley.rtp.rtcp.Nack;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.VIDEO;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.RTX_SSRC;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.VIDEO_SSRC;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.payload;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.video;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers how a send stream changes during a call: frames of another negotiated payload type (an encoding that
/// selects another codec) take the full media path and their own RTX payload type, a stream replaced for a
/// renegotiation continues its source, and a stream created again for a source that stopped continues its
/// sequence numbers.
@DisplayName("send stream changes")
class SendStreamChangesTest {
    /// Sends one single-packet frame of `payloadType`.
    private static void sendFrame(RtpSendStream stream, int value, long timestamp, int payloadType)
            throws Exception {
        stream.send(List.of(PacketizedPayload.of(payload(value), true)), timestamp, VIDEO,
                RtpSendStream.FrameInfo.ofKeyFrame(640, 360), payloadType);
    }

    @Test
    @DisplayName("sends an alternative payload type as media and retransmits it with its own RTX payload type")
    void alternative() throws Exception {
        var pair = new RtpSessionTest.Pair();
        var stream = pair.left.createSendStream(video().rtx(RTX_SSRC, 97).feedback(Set.of(FeedbackMechanism.NACK))
                .alternative(98, 90_000, 99).alternative(100, 90_000).build());
        sendFrame(stream, 1, 0, 98);
        var sent = pair.net.left.sentRtp.getLast();
        assertEquals(98, sent.payloadType());
        assertEquals(1, stream.statistics().framesSent(), "the frame is counted");
        assertEquals(98, stream.lastPayloadType());
        RtpSessionMembershipTest.injectRtcp(pair.net, new Nack(20, VIDEO_SSRC, List.of(sent.sequence())));
        var rtx = pair.net.left.sentRtp.getLast();
        assertEquals(RTX_SSRC, rtx.ssrc());
        assertEquals(99, rtx.payloadType(), "the RTX payload type whose apt is 98");
        sendFrame(stream, 2, 3000, 100);
        var withoutRtx = pair.net.left.sentRtp.getLast();
        var before = pair.net.left.sentRtp.size();
        RtpSessionMembershipTest.injectRtcp(pair.net, new Nack(20, VIDEO_SSRC, List.of(withoutRtx.sequence())));
        assertEquals(before, pair.net.left.sentRtp.size(), "no RTX payload type repairs 100, so none is sent");
        assertThrows(IllegalArgumentException.class, () -> sendFrame(stream, 3, 6000, 101));
    }

    @Test
    @DisplayName("replaces a stream without a BYE, continuing its sequence numbers and statistics")
    void replace() throws Exception {
        var pair = new RtpSessionTest.Pair();
        var stream = pair.left.createSendStream(video().build());
        sendFrame(stream, 1, 0, 96);
        var last = pair.net.left.sentRtp.getLast().sequence();
        var replacement = pair.left.replaceSendStream(stream, video().rtx(RTX_SSRC, 97).build());
        sendFrame(replacement, 2, 3000, 96);
        assertEquals((last + 1) & 0xFFFF, pair.net.left.sentRtp.getLast().sequence());
        assertEquals(2, replacement.statistics().framesSent());
        assertTrue(pair.net.left.sentRtcpOf(Bye.class).isEmpty(), "no BYE for a replacement");
        sendFrame(stream, 3, 6000, 96);
        assertEquals(3, pair.net.left.sentRtp.size(), "a frame sent on the replaced stream goes out");
        assertEquals((last + 2) & 0xFFFF, pair.net.left.sentRtp.getLast().sequence(),
                "on the replacement's sequence numbers");
        assertEquals(3, replacement.statistics().framesSent(), "and in its counters");
        assertEquals(0, stream.statistics().droppedPackets());
    }

    @Test
    @DisplayName("hands a replacement what the replaced stream was asked to send and the packets its pacer held")
    void handOff() throws Exception {
        var pair = new RtpSessionTest.Pair();
        var held = new java.util.ArrayList<java.util.Map.Entry<java.nio.ByteBuffer, OutgoingPacketScheduler.PacketSink>>();
        OutgoingPacketScheduler pacer = (packet, priority, ssrc, sink) -> held.add(java.util.Map.entry(packet, sink));
        var left = pair.net.session(pair.net.left, 10).scheduler(pacer).build();
        var stream = left.createSendStream(video().build());
        stream.send(List.of(PacketizedPayload.of(payload(1), false), PacketizedPayload.of(payload(2), true)), 0,
                VIDEO, RtpSendStream.FrameInfo.ofKeyFrame(640, 360), 96);
        assertEquals(2, held.size(), "the pacer holds the key frame");
        var replacement = left.replaceSendStream(stream, video().alternative(98, 90_000).build());
        // A sender still holding the replaced stream, as a pipeline the renegotiation has not swapped yet
        stream.send(List.of(PacketizedPayload.of(payload(3), true)), 3000, VIDEO,
                RtpSendStream.FrameInfo.DELTA, 96);
        stream.sendWithPayloadType(101, List.of(PacketizedPayload.of(payload(4), true)), 6000, VIDEO);
        for (var entry : List.copyOf(held)) {
            entry.getValue().send(entry.getKey());
        }
        var sent = pair.net.left.sentRtp;
        assertEquals(4, sent.size(), "nothing is dropped: " + sent);
        for (var index = 1; index < sent.size(); index++) {
            assertEquals((sent.get(index - 1).sequence() + 1) & 0xFFFF, sent.get(index).sequence());
        }
        assertEquals(0, stream.statistics().droppedPackets());
        assertEquals(0, replacement.statistics().droppedPackets());
        assertEquals(4, replacement.statistics().packetsSent(), "every packet counts on the replacement");
        assertEquals(2, replacement.statistics().framesSent());
    }

    @Test
    @DisplayName("continues the sequence numbers of a source recreated after more than 64 other sources stopped")
    void resumeAfterManySources() throws Exception {
        var pair = new RtpSessionTest.Pair();
        var stream = pair.left.createSendStream(video().build());
        sendFrame(stream, 1, 0, 96);
        var last = pair.net.left.sentRtp.getLast().sequence();
        pair.left.removeSendStream(stream);
        for (var index = 0; index < 200; index++) {
            var other = pair.left.createSendStream(
                    com.github.auties00.parley.rtp.session.SendStreamConfig.builder("o" + index, 50_000 + index, 96, 90_000).build());
            pair.left.removeSendStream(other);
        }
        var again = pair.left.createSendStream(video().build());
        sendFrame(again, 2, 3000, 96);
        assertEquals((last + 1) & 0xFFFF, pair.net.left.sentRtp.getLast().sequence());
    }

    @Test
    @DisplayName("continues the sequence numbers of an SSRC a stream moves back to")
    void resumeAfterSsrcChange() throws Exception {
        var pair = new RtpSessionTest.Pair();
        var stream = pair.left.createSendStream(video().build());
        sendFrame(stream, 1, 0, 96);
        stream.changeSsrc(5555);
        var other = pair.left.createSendStream(video().build());
        sendFrame(other, 2, 3000, 96);
        var last = pair.net.left.sentRtp.getLast().sequence();
        pair.left.removeSendStream(other);
        stream.changeSsrc(VIDEO_SSRC);
        sendFrame(stream, 3, 6000, 96);
        assertEquals(VIDEO_SSRC, pair.net.left.sentRtp.getLast().ssrc());
        assertEquals((last + 1) & 0xFFFF, pair.net.left.sentRtp.getLast().sequence());
    }

    @Test
    @DisplayName("restarts every statistic of the stream together when its media SSRC changes")
    void ssrcChangeRestartsStatistics() throws Exception {
        var pair = new RtpSessionTest.Pair();
        var stream = pair.left.createSendStream(video().feedback(Set.of(FeedbackMechanism.NACK,
                FeedbackMechanism.PLI)).build());
        for (var frame = 0; frame < 5; frame++) {
            sendFrame(stream, frame, frame * 3000L, 96);
        }
        var sent = pair.net.left.sentRtp.getLast();
        RtpSessionMembershipTest.injectRtcp(pair.net, new Nack(20, VIDEO_SSRC, List.of(sent.sequence())));
        RtpSessionMembershipTest.injectRtcp(pair.net,
                new com.github.auties00.parley.rtp.rtcp.PictureLossIndication(20, VIDEO_SSRC));
        var before = stream.statistics();
        assertEquals(1, before.retransmittedPacketsSent());
        assertEquals(5, before.framesSent());
        stream.changeSsrc(5555);
        var after = stream.statistics();
        assertEquals(5555, after.ssrc());
        assertEquals(0, after.packetsSent());
        assertEquals(0, after.bytesSent());
        assertEquals(0, after.retransmittedPacketsSent(), "a subset of packetsSent");
        assertEquals(0, after.retransmittedBytesSent(), "a subset of bytesSent");
        assertEquals(0, after.framesSent());
        assertEquals(0, after.keyFramesSent());
        assertEquals(0, after.nackCount());
        assertEquals(0, after.pliCount());
        assertEquals(java.time.Duration.ZERO, after.totalPacketSendDelay());
        assertTrue(after.remote().isEmpty());
        sendFrame(stream, 6, 18_000, 96);
        var next = stream.statistics();
        assertEquals(1, next.framesSent());
        assertTrue(next.retransmittedPacketsSent() <= next.packetsSent());
    }

    @Test
    @DisplayName("continues the sequence numbers of a source that stopped and starts again")
    void resume() throws Exception {
        var pair = new RtpSessionTest.Pair();
        var stream = pair.left.createSendStream(video().build());
        sendFrame(stream, 1, 0, 96);
        var last = pair.net.left.sentRtp.getLast().sequence();
        pair.left.removeSendStream(stream);
        var again = pair.left.createSendStream(video().build());
        sendFrame(again, 2, 3000, 96);
        assertEquals((last + 1) & 0xFFFF, pair.net.left.sentRtp.getLast().sequence());
    }
}
