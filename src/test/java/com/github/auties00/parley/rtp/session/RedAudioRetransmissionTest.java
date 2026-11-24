package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.AUDIO;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.EXTENSIONS;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.payload;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.send;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// RFC 4588 section 4 has the receiver restore the original payload type from the `apt` of the RTX payload type. The
/// RTX payload type of a redundant audio (RFC 2198) stream repairs the media payload type, so a RED packet in the
/// history is retransmitted as its primary block alone, never as a media packet carrying the RED block headers and the
/// redundant frames.
@DisplayName("retransmission of a redundant audio packet")
class RedAudioRetransmissionTest {
    @Test
    @DisplayName("delivers a retransmitted RED audio packet with the payload of its frame")
    void retransmittedRedPayload() throws Exception {
        var pair = new RtpSessionTest.Pair();
        var stream = pair.left.createSendStream(SendStreamConfig.builder("v", 7, 111, 48_000).extensions(EXTENSIONS)
                .red(new RedConfig(63, 2)).rtx(2222, 97).feedback(Set.of(FeedbackMechanism.NACK)).build());
        var received = new ArrayList<RtpPacket>();
        pair.right.createReceiveStream(ReceiveStreamConfig.builder(111, 48_000).mid("v").redPayloadType(63)
                        .rtxPayloadType(97, 111).feedback(Set.of(FeedbackMechanism.NACK)).extensions(EXTENSIONS)
                        .build(),
                packet -> received.add(packet.copy()), sequence -> {
                });
        // Three media packets in a row are lost: the redundancy of distance 2 cannot rebuild the first one, so
        // only its retransmission can
        var count = new int[1];
        pair.net.left.dropRtp = packet -> packet.ssrc() == 7 && count[0]++ >= 5 && count[0] <= 8;
        for (var frame = 0; frame < 20; frame++) {
            send(stream, List.of(payload(frame)), 960L * frame, false, Map.of(), AUDIO);
            pair.net.deliver();
            pair.net.clock.advanceMillis(20);
            pair.right.tick();
            pair.left.tick();
            pair.net.deliver();
        }
        assertTrue(pair.net.left.sentRtp.stream().anyMatch(packet -> packet.ssrc() == 2222),
                "the lost packet was retransmitted");
        for (var packet : received) {
            assertEquals(111, packet.payloadType());
            // Every frame is a 3-byte Opus payload
            assertEquals(3, packet.payloadLength(), "sequence " + packet.sequence() + " delivered as Opus with payload "
                    + bytes(packet.payload()));
        }
    }

    private static String bytes(ByteBuffer payload) {
        var out = new byte[payload.remaining()];
        payload.duplicate().get(out);
        return Arrays.toString(out);
    }
}
