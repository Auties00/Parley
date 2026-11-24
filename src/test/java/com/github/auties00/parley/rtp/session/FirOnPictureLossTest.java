package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.rtcp.FullIntraRequest;
import com.github.auties00.parley.rtp.rtcp.PictureLossIndication;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// RFC 5104 section 4.3.1.2: a FIR is not sent as a reaction to picture losses. A receive stream that loses more
/// packets than its NACK tracker follows asks for a key frame on its own, by PLI only.
@DisplayName("key frame requests a receive stream makes on its own")
class FirOnPictureLossTest {
    private static ByteBuffer rtp(int sequence) {
        return RtpPacketWriter.into(ByteBuffer.allocate(64)).payloadType(96).sequence(sequence & 0xFFFF)
                .timestamp(3000L * sequence).ssrc(500).payload(ByteBuffer.wrap(new byte[]{1, 2})).finish();
    }

    private static TestNetwork loseTooManyPackets(Set<FeedbackMechanism> feedback) {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).build();
        session.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).ssrc(500).feedback(feedback).build());
        for (var sequence = 1000; sequence < 1010; sequence++) {
            net.right.rtpReceiver.receive(rtp(sequence), net.clock.nanos());
            net.clock.advanceMillis(10);
            session.tick();
        }
        // 1500 packets lost in a row: more than the NACK tracker follows
        for (var sequence = 2510; sequence < 2520; sequence++) {
            net.right.rtpReceiver.receive(rtp(sequence), net.clock.nanos());
            net.clock.advanceMillis(10);
            session.tick();
        }
        net.clock.advanceMillis(2000);
        session.tick();
        return net;
    }

    @Test
    @DisplayName("sends no FIR when the loss is too large to NACK and PLI was not negotiated")
    void noFirForLoss() {
        var net = loseTooManyPackets(Set.of(FeedbackMechanism.NACK, FeedbackMechanism.FIR));
        assertEquals(0, net.right.sentRtcpOf(FullIntraRequest.class).size());
        assertEquals(0, net.right.sentRtcpOf(PictureLossIndication.class).size());
    }

    @Test
    @DisplayName("sends a PLI when the loss is too large to NACK and PLI was negotiated")
    void pliForLoss() {
        var net = loseTooManyPackets(Set.of(FeedbackMechanism.NACK, FeedbackMechanism.PLI, FeedbackMechanism.FIR));
        assertEquals(0, net.right.sentRtcpOf(FullIntraRequest.class).size());
        assertEquals(1, net.right.sentRtcpOf(PictureLossIndication.class).size());
    }
}
