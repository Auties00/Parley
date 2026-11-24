package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacketWriter;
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

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// RFC 4588 has a receiver stop requesting retransmissions for an SSRC that sent a BYE, but a source that sends
/// again on the same SSRC is a member again (RFC 3550 section 6.3.4). A Parley sender whose section stops sending
/// says BYE and, when it sends again, resumes the same SSRC and sequence numbers, so the receive stream must NACK
/// the losses of the resumed source and ask it for key frames again.
@DisplayName("NACKs for a source that resumes after its BYE")
class NackAfterByeAndResumeTest {
    private static final long MEDIA_SSRC = 500;

    private static ByteBuffer rtp(int sequence) {
        return RtpPacketWriter.into(ByteBuffer.allocate(64)).payloadType(96).sequence(sequence)
                .timestamp(3000L * sequence).ssrc(MEDIA_SSRC).payload(ByteBuffer.wrap(new byte[]{1, 2})).finish();
    }

    @Test
    @DisplayName("NACKs a loss of the resumed source and asks it for key frames again")
    void nackedAfterResume() {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).build();
        session.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).ssrc(MEDIA_SSRC)
                .feedback(Set.of(FeedbackMechanism.NACK, FeedbackMechanism.PLI)).build());
        for (var sequence = 100; sequence < 150; sequence++) {
            net.right.rtpReceiver.receive(rtp(sequence), net.clock.nanos());
            net.clock.advanceMillis(20);
            session.tick();
        }
        // the sender pauses its encoding: a BYE for its SSRC
        net.right.rtcpReceiver.receive(RtcpPacket.encodeCompound(List.of(new ReceiverReport(MEDIA_SSRC, List.of()),
                new Bye(List.of(MEDIA_SSRC), Optional.empty())), 0), net.clock.nanos());
        net.clock.advanceMillis(2_000);
        session.tick();
        // and resumes it on the same SSRC; 160 is lost, then 2000 packets later a gap too large to NACK
        net.right.sentRtcp.clear();
        for (var sequence = 150; sequence < 200; sequence++) {
            if (sequence != 160) {
                net.right.rtpReceiver.receive(rtp(sequence), net.clock.nanos());
            }
            net.clock.advanceMillis(20);
            session.tick();
        }
        var nacked = new ArrayList<Integer>();
        for (var nack : net.right.sentRtcpOf(Nack.class)) {
            if (nack.mediaSsrc() == MEDIA_SSRC) {
                nacked.addAll(nack.sequences());
            }
        }
        net.right.rtpReceiver.receive(rtp(3_000), net.clock.nanos());
        net.clock.advanceMillis(20);
        session.tick();
        net.right.rtpReceiver.receive(rtp(3_001), net.clock.nanos());
        net.clock.advanceMillis(20);
        session.tick();
        var plis = net.right.sentRtcpOf(PictureLossIndication.class).stream()
                .filter(pli -> pli.mediaSsrc() == MEDIA_SSRC).count();
        assertTrue(nacked.contains(160), "the resumed source's loss of 160 was never NACKed; NACKed: " + nacked);
        assertFalse(plis == 0, "a gap of 2800 packets of the resumed source asked for no key frame");
    }
}
