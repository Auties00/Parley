package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.extension.Mid;
import com.github.auties00.parley.rtp.rtcp.Bye;
import com.github.auties00.parley.rtp.rtcp.Nack;
import com.github.auties00.parley.rtp.rtcp.PictureLossIndication;
import com.github.auties00.parley.rtp.rtcp.ReceiverReport;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static com.github.auties00.parley.rtp.session.RtpSessionTest.EXTENSIONS;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.videoReceiver;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers loss tracking after a receive stream follows its peer to a new SSRC: the new source's sequence numbers
/// start afresh, whether below or far above the old source's.
@DisplayName("NACK generation after the media SSRC changes")
class NackAfterSsrcChangeTest {
    private static ByteBuffer packet(long ssrc, int sequence) {
        return RtpPacketWriter.into(ByteBuffer.allocate(64)).ssrc(ssrc).payloadType(96).sequence(sequence & 0xFFFF)
                .timestamp(3000L * sequence).extension(1, new Mid("v").encode())
                .payload(ByteBuffer.wrap(new byte[]{1})).finish();
    }

    @Test
    @DisplayName("a loss on the new SSRC is NACKed when the new source starts below the old one's sequence numbers")
    void nacksLossOfNewSource() {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).extensions(EXTENSIONS).build();
        session.createReceiveStream(videoReceiver().feedback(Set.of(FeedbackMechanism.NACK)).build());
        for (var sequence = 5000; sequence < 5010; sequence++) {
            net.clock.advanceMillis(20);
            net.right.rtpReceiver.receive(packet(100, sequence), net.clock.nanos());
        }
        net.right.rtcpReceiver.receive(RtcpPacket.encodeCompound(List.of(new ReceiverReport(100, List.of()),
                new Bye(List.of(100L), Optional.empty())), 0), net.clock.nanos());
        for (var sequence = 100; sequence < 110; sequence++) {
            net.clock.advanceMillis(20);
            if (sequence == 105) {
                continue;
            }
            net.right.rtpReceiver.receive(packet(200, sequence), net.clock.nanos());
        }
        net.clock.advanceMillis(2_000);
        session.tick();
        var nacked = new ArrayList<Integer>();
        for (var nack : net.right.sentRtcpOf(Nack.class)) {
            assertEquals(200, nack.mediaSsrc());
            nacked.addAll(nack.sequences());
        }
        assertEquals(200, session.receiveStreams().getFirst().statistics().ssrc().orElseThrow());
        assertTrue(nacked.contains(105), "sequence 105 of SSRC 200 is NACKed, NACKs sent: " + nacked);
    }

    @Test
    @DisplayName("a new source starting far above the old one's sequence numbers is not taken for a burst of loss")
    void noKeyFrameRequestForSequenceJump() {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).extensions(EXTENSIONS).build();
        session.createReceiveStream(videoReceiver()
                .feedback(Set.of(FeedbackMechanism.NACK, FeedbackMechanism.PLI)).build());
        for (var sequence = 10; sequence < 20; sequence++) {
            net.clock.advanceMillis(20);
            net.right.rtpReceiver.receive(packet(100, sequence), net.clock.nanos());
        }
        net.right.rtcpReceiver.receive(RtcpPacket.encodeCompound(List.of(new ReceiverReport(100, List.of()),
                new Bye(List.of(100L), Optional.empty())), 0), net.clock.nanos());
        for (var sequence = 30_000; sequence < 30_010; sequence++) {
            net.clock.advanceMillis(20);
            net.right.rtpReceiver.receive(packet(200, sequence), net.clock.nanos());
        }
        net.clock.advanceMillis(2_000);
        session.tick();
        assertEquals(List.of(), net.right.sentRtcpOf(PictureLossIndication.class),
                "no packet of SSRC 200 was lost");
        assertEquals(List.of(), net.right.sentRtcpOf(Nack.class), "no packet of SSRC 200 was lost");
    }
}
