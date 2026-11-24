package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.extension.Mid;
import com.github.auties00.parley.rtp.rtcp.Nack;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Set;

import static com.github.auties00.parley.rtp.session.RtpSessionTest.EXTENSIONS;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.videoReceiver;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The receive stream NACKs a number lost below the first packet it received when the first packets of a video
/// stream (its first key frame) arrive reordered, so the key frame completes without a PLI and a second key frame.
@DisplayName("NACK generation for a packet lost below the first one received")
class NackBelowFirstReceivedPacketTest {
    private static ByteBuffer packet(int sequence) {
        return RtpPacketWriter.into(ByteBuffer.allocate(64)).ssrc(300).payloadType(96).sequence(sequence & 0xFFFF)
                .timestamp(9000).extension(1, new Mid("v").encode())
                .payload(ByteBuffer.wrap(new byte[]{1})).finish();
    }

    @Test
    @DisplayName("NACKs a number skipped between packets that arrived after the first one, below it")
    void nacked() {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).extensions(EXTENSIONS).build();
        session.createReceiveStream(videoReceiver().feedback(Set.of(FeedbackMechanism.NACK)).build());
        // The key frame's packets 1000..1003: 1003 overtakes the others, 1001 is lost
        net.clock.advanceMillis(20);
        net.right.rtpReceiver.receive(packet(1003), net.clock.nanos());
        net.clock.advanceMillis(2);
        net.right.rtpReceiver.receive(packet(1000), net.clock.nanos());
        net.clock.advanceMillis(2);
        net.right.rtpReceiver.receive(packet(1002), net.clock.nanos());
        for (var sequence = 1004; sequence < 1010; sequence++) {
            net.clock.advanceMillis(20);
            net.right.rtpReceiver.receive(packet(sequence), net.clock.nanos());
        }
        net.clock.advanceMillis(500);
        session.tick();
        var nacked = new ArrayList<Integer>();
        for (var nack : net.right.sentRtcpOf(Nack.class)) {
            nacked.addAll(nack.sequences());
        }
        assertTrue(nacked.contains(1001), "sequence 1001 was never NACKed; NACKs sent: " + nacked);
    }
}
