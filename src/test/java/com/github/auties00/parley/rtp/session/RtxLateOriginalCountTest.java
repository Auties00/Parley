package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.rtcp.Nack;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/// With RTX negotiated, retransmissions arrive only on the RTX SSRC: an original that was merely reordered past its
/// NACK is not a retransmission, so `retransmittedPacketsReceived` counts the one RTX copy the sender resent.
@DisplayName("retransmitted packets with RTX and a late original")
class RtxLateOriginalCountTest {
    private static ByteBuffer rtp(int payloadType, long ssrc, int sequence, long timestamp, byte[] payload) {
        return RtpPacketWriter.into(ByteBuffer.allocate(64)).payloadType(payloadType).sequence(sequence)
                .timestamp(timestamp).ssrc(ssrc).payload(ByteBuffer.wrap(payload)).finish();
    }

    @Test
    @DisplayName("a NACKed packet arriving late and then as RTX counts one retransmission")
    void countedOnce() {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).build();
        var stream = session.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).ssrc(500).rtxSsrc(600)
                .rtxPayloadType(97, 96).feedback(Set.of(FeedbackMechanism.NACK)).build());
        net.right.rtpReceiver.receive(rtp(96, 500, 1, 0, new byte[]{1}), net.clock.nanos());
        net.clock.advanceMillis(10);
        net.right.rtpReceiver.receive(rtp(96, 500, 2, 3000, new byte[]{1}), net.clock.nanos());
        net.clock.advanceMillis(10);
        net.right.rtpReceiver.receive(rtp(96, 500, 4, 9000, new byte[]{1}), net.clock.nanos());
        net.clock.advanceMillis(10);
        session.tick();
        assertFalse(net.right.sentRtcpOf(Nack.class).isEmpty(), "packet 3 is NACKed");
        // the original, only reordered, then the sender's RTX answer to the NACK (original sequence 3)
        net.right.rtpReceiver.receive(rtp(96, 500, 3, 6000, new byte[]{1}), net.clock.nanos());
        net.right.rtpReceiver.receive(rtp(97, 600, 1, 6000, new byte[]{0, 3, 1}), net.clock.nanos());
        assertEquals(1, stream.statistics().retransmittedPacketsReceived());
    }
}
