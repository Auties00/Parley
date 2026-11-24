package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.rtcp.Bye;
import com.github.auties00.parley.rtp.rtcp.Nack;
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
import static com.github.auties00.parley.rtp.session.RtpSessionTest.video;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.videoReceiver;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// RFC 4588: "In the case of an SSRC collision or an RTCP BYE, the receiver MUST stop requesting retransmissions for
/// that SSRC". A packet whose every retransmission is lost stays missing when the source leaves, and the receive
/// stream must not keep NACKing it.
@DisplayName("NACKs after the source said BYE")
class NackAfterByeTest {
    @Test
    @DisplayName("stops NACKing a media SSRC once its BYE arrived")
    void noNackAfterBye() throws Exception {
        var pair = new Pair();
        var stream = pair.left.createSendStream(video().rtx(RTX_SSRC, 97)
                .feedback(Set.of(FeedbackMechanism.NACK)).build());
        pair.receive(videoReceiver().rtxPayloadType(97, 96).feedback(Set.of(FeedbackMechanism.NACK)).build());
        // The fifth media packet is lost, and so is every retransmission of it
        var lost = new int[]{-1};
        pair.net.left.dropRtp = packet -> {
            if (packet.ssrc() == RTX_SSRC) {
                return true;
            }
            if (lost[0] < 0 && RtpSessionTest.valueOf(packet) == 5) {
                lost[0] = packet.sequence();
                return true;
            }
            return false;
        };
        for (var frame = 1; frame <= 10; frame++) {
            send(stream, List.<ByteBuffer>of(payload(frame)), 3000L * frame, true, Map.of(), VIDEO);
            pair.net.deliver();
            pair.net.clock.advanceMillis(20);
        }
        assertTrue(nacksFor(pair, lost[0]) > 0, "the loss was NACKed before the BYE");

        // The sender leaves: its BYE reaches the receiver
        pair.left.removeSendStream(stream);
        pair.net.deliver();
        assertFalse(pair.net.left.sentRtcpOf(Bye.class).isEmpty(), "the sender said BYE");
        var before = nacksFor(pair, lost[0]);

        for (var step = 0; step < 30; step++) {
            pair.net.clock.advanceMillis(100);
            pair.right.tick();
            pair.net.deliver();
        }
        var after = nacksFor(pair, lost[0]) - before;
        assertEquals(0, after, "NACKs sent to SSRC " + VIDEO_SSRC + " for sequence " + lost[0]
                + " after its BYE arrived");
    }

    private static long nacksFor(Pair pair, int sequence) {
        var count = 0L;
        for (var nack : new ArrayList<>(pair.net.right.sentRtcpOf(Nack.class))) {
            if (nack.mediaSsrc() == VIDEO_SSRC && nack.sequences().contains(sequence)) {
                count++;
            }
        }
        return count;
    }
}
