package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.rtcp.Nack;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A source that restarts its sequence numbers lower on the same SSRC (RFC 3550 A.1 recognises the restart after
/// two sequential packets) must keep being delivered, and its losses NACKed, rather than being dropped as too old
/// or as duplicates until the numbers pass the old highest.
@DisplayName("sequence number restart on one SSRC")
class SequenceRestartDeliveryTest {
    private static ByteBuffer rtp(int sequence, long timestamp) {
        return RtpPacketWriter.into(ByteBuffer.allocate(64)).payloadType(96).sequence(sequence & 0xFFFF)
                .timestamp(timestamp).ssrc(500).payload(ByteBuffer.wrap(new byte[]{1, 2})).finish();
    }

    @Test
    @DisplayName("packets after a backward restart of 5000 are delivered")
    void deliveredAfterRestart() {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).build();
        var delivered = new ArrayList<Integer>();
        session.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).build(),
                packet -> delivered.add(packet.sequence()), sequence -> {
                });
        for (var index = 0; index < 100; index++) {
            net.right.rtpReceiver.receive(rtp(10_000 + index, index * 3000L), net.clock.nanos());
            net.clock.advanceMillis(10);
        }
        delivered.clear();
        for (var index = 0; index < 100; index++) {
            net.right.rtpReceiver.receive(rtp(5_000 + index, 300_000 + index * 3000L), net.clock.nanos());
            net.clock.advanceMillis(10);
        }
        assertTrue(delivered.size() >= 98, "after the restart only " + delivered.size() + " of 100 were delivered");
    }

    @Test
    @DisplayName("a loss after a backward restart is NACKed")
    void nackedAfterRestart() {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).build();
        session.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).ssrc(500)
                .feedback(Set.of(FeedbackMechanism.NACK)).build());
        for (var index = 0; index < 100; index++) {
            net.right.rtpReceiver.receive(rtp(10_000 + index, index * 3000L), net.clock.nanos());
            net.clock.advanceMillis(10);
        }
        for (var index = 0; index < 100; index++) {
            if (index != 50) {
                net.right.rtpReceiver.receive(rtp(5_000 + index, 300_000 + index * 3000L), net.clock.nanos());
            }
            net.clock.advanceMillis(10);
            session.tick();
        }
        assertFalse(net.right.sentRtcpOf(Nack.class).stream().noneMatch(nack -> nack.sequences().contains(5_050)),
                "the lost packet 5050 was never NACKed");
    }
}
