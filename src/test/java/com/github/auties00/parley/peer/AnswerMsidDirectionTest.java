package com.github.auties00.parley.peer;

import com.github.auties00.parley.sdp.MediaDirection;
import com.github.auties00.parley.sdp.SdpAttribute;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/// Covers the `a=msid` lines of an answer whose transceiver sends while the offer does not receive: RFC 9429 section
/// 5.3.1 writes them for the transceiver's own direction, and without them the answerer finds negotiation needed
/// after every such answer.
@DisplayName("a=msid of an answer to an offer that does not receive")
class AnswerMsidDirectionTest {
    /// {@return two negotiated peers that both send and receive on one audio transceiver}
    private static Peers.Peer[] sendingBothWays() {
        var a = peer();
        var b = peer();
        a.pc().addTransceiver(LocalTrack.audio("mic"), TransceiverInit.of(TransceiverDirection.SENDRECV));
        negotiate(a, b);
        var answering = b.pc().getTransceivers().getFirst();
        answering.sender().replaceTrack(LocalTrack.audio("reply"));
        answering.setDirection(TransceiverDirection.SENDRECV);
        negotiate(b, a);
        a.drain();
        b.drain();
        return new Peers.Peer[]{a, b};
    }

    /// Asserts that the current local description of `peer`, an answer, has `direction` and names its sender.
    private static void assertAnswered(Peers.Peer peer, MediaDirection direction) {
        var current = peer.pc().currentLocalDescription().orElseThrow();
        var description = parse(current);
        var section = description.media().getFirst();
        assertEquals(JsepType.ANSWER, current.type());
        assertEquals(direction, description.direction(section));
        assertFalse(section.attributes(SdpAttribute.Msid.class).isEmpty(), "the answer has no a=msid");
    }

    @Test
    @DisplayName("is written when both sides are sendonly, so neither finds negotiation needed again")
    void bothSendonly() {
        var peers = sendingBothWays();
        var a = peers[0];
        var b = peers[1];
        a.pc().getTransceivers().getFirst().setDirection(TransceiverDirection.SENDONLY);
        negotiate(a, b);
        b.pc().getTransceivers().getFirst().setDirection(TransceiverDirection.SENDONLY);
        a.drain();
        assertEquals(1, b.count(PeerConnectionEvent.NegotiationNeeded.class));
        negotiate(b, a);
        assertAnswered(a, MediaDirection.INACTIVE);
        assertEquals(0, a.count(PeerConnectionEvent.NegotiationNeeded.class), "the answerer asks for a new exchange");
        assertEquals(0, b.count(PeerConnectionEvent.NegotiationNeeded.class));
        a.pc().close();
        b.pc().close();
    }

    @Test
    @DisplayName("is written by the side put on hold, which finds no negotiation needed")
    void hold() {
        var peers = sendingBothWays();
        var a = peers[0];
        var b = peers[1];
        a.pc().getTransceivers().getFirst().setDirection(TransceiverDirection.INACTIVE);
        assertEquals(1, a.count(PeerConnectionEvent.NegotiationNeeded.class));
        negotiate(a, b);
        assertAnswered(b, MediaDirection.INACTIVE);
        assertEquals(0, b.count(PeerConnectionEvent.NegotiationNeeded.class), "the held side asks for a new exchange");
        assertEquals(0, a.count(PeerConnectionEvent.NegotiationNeeded.class));
        a.pc().restartIce();
        a.drain();
        negotiate(a, b);
        assertEquals(0, b.count(PeerConnectionEvent.NegotiationNeeded.class), "again after an ICE restart while held");
        a.pc().close();
        b.pc().close();
    }
}
