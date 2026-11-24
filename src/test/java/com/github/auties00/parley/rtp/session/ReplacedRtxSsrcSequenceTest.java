package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.rtcp.Nack;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.VIDEO;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.EXTENSIONS;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.RTX_SSRC;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.VIDEO_SSRC;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.payload;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.send;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.video;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/// The session keeps, for its lifetime, the next sequence number of every SSRC a send stream stopped using, so a
/// stream that sends on that SSRC again continues its sequence space instead of rewinding into numbers the SRTP
/// context of the SSRC already protected (which reuses AES-CM keystream, or makes SRTP refuse the packets as
/// replays), including an RTX SSRC that `replaceSendStream` drops because the new configuration has no RTX.
@DisplayName("RTX sequence of an SSRC a replacement stopped using")
class ReplacedRtxSsrcSequenceTest {
    @Test
    @DisplayName("continues the RTX sequence of an SSRC dropped by a replacement when a stream uses it again")
    void rtxSequenceContinues() throws Exception {
        var net = new TestNetwork();
        var session = net.session(net.left, 10).extensions(EXTENSIONS).build();
        var withRtx = video().rtx(RTX_SSRC, 97).feedback(Set.of(FeedbackMechanism.NACK)).build();
        var stream = session.createSendStream(withRtx);
        for (var frame = 0; frame < 5; frame++) {
            send(stream, List.of(payload(frame)), 3000L * frame, true, Map.of(), VIDEO);
        }
        var media = new ArrayList<Integer>();
        for (var packet : net.left.sentRtp) {
            media.add(packet.sequence());
        }
        // The peer asks for every packet: five retransmissions go out on the RTX SSRC
        RtpSessionMembershipTest.injectRtcp(net, new Nack(20, VIDEO_SSRC, media));
        var lastRtx = lastSequenceOn(net, RTX_SSRC);
        assertFalse(lastRtx < 0, "no retransmission was sent");

        // A renegotiation drops RTX, then the stream is removed and created again with RTX
        var withoutRtx = session.replaceSendStream(stream, video().feedback(Set.of(FeedbackMechanism.NACK)).build());
        session.removeSendStream(withoutRtx);
        var again = session.createSendStream(withRtx);
        send(again, List.of(payload(9)), 3000L * 9, true, Map.of(), VIDEO);
        var resent = net.left.sentRtp.getLast().sequence();
        RtpSessionMembershipTest.injectRtcp(net, new Nack(20, VIDEO_SSRC, List.of(resent)));
        var next = lastSequenceOn(net, RTX_SSRC);
        assertEquals((lastRtx + 1) & 0xFFFF, next, "first RTX sequence number on SSRC " + RTX_SSRC
                + " after the stream came back (the last one sent on it was " + lastRtx + ")");
    }

    private static int lastSequenceOn(TestNetwork net, long ssrc) {
        var sequence = -1;
        for (var packet : net.left.sentRtp) {
            if (packet.ssrc() == ssrc) {
                sequence = packet.sequence();
            }
        }
        return sequence;
    }
}
