package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Probes of the RFC 9429 state machine and the W3C exception mapping at its edges: rollback in every state, calls
/// in the wrong state, candidates before a remote description, sections the peer rejects, and stopping during a
/// negotiation.
@DisplayName("JSEP probes")
class JsepProbeTest {
    @Test
    @DisplayName("rollback is refused in stable and in both provisional-answer states, as the W3C algorithm says")
    void rollbackStates() {
        var a = peer();
        assertThrows(InvalidStateException.class, () -> a.pc().setLocalDescription(JsepDescription.rollback()));
        assertThrows(InvalidStateException.class, () -> a.pc().setRemoteDescription(JsepDescription.rollback()));
        a.pc().addTransceiver(MediaKind.AUDIO);
        var b = peer();
        var offer = a.pc().createOffer();
        a.pc().setLocalDescription(offer);
        b.pc().setRemoteDescription(offer);
        var answer = b.pc().createAnswer();
        b.pc().setLocalDescription(new JsepDescription(JsepType.PRANSWER, answer.sdp()));
        assertEquals(SignalingState.HAVE_LOCAL_PRANSWER, b.pc().signalingState());
        assertThrows(InvalidStateException.class, () -> b.pc().setLocalDescription(JsepDescription.rollback()));
        a.pc().setRemoteDescription(new JsepDescription(JsepType.PRANSWER, answer.sdp()));
        assertEquals(SignalingState.HAVE_REMOTE_PRANSWER, a.pc().signalingState());
        assertThrows(InvalidStateException.class, () -> a.pc().setRemoteDescription(JsepDescription.rollback()));
        b.pc().setLocalDescription(answer);
        a.pc().setRemoteDescription(answer);
        assertEquals(SignalingState.STABLE, a.pc().signalingState());
        assertEquals(SignalingState.STABLE, b.pc().signalingState());
    }

    @Test
    @DisplayName("createAnswer outside have-remote-offer and an answer in stable fail with InvalidStateException")
    void wrongStates() {
        var a = peer();
        a.pc().addTransceiver(MediaKind.AUDIO);
        assertThrows(InvalidStateException.class, () -> a.pc().createAnswer());
        var offer = a.pc().createOffer();
        a.pc().setLocalDescription(offer);
        assertThrows(InvalidStateException.class, () -> a.pc().createAnswer());
        var b = peer();
        assertThrows(InvalidStateException.class, () -> b.pc().setRemoteDescription(
                JsepDescription.answer(offer.sdp())));
        assertThrows(InvalidStateException.class, () -> b.pc().setLocalDescription(
                JsepDescription.answer(offer.sdp())));
        assertEquals(SignalingState.STABLE, b.pc().signalingState());
    }

    @Test
    @DisplayName("a candidate before any remote description is InvalidStateException; one for an unknown section is "
            + "OperationErrorException")
    void candidates() {
        var a = peer();
        var b = peer();
        a.pc().addTransceiver(MediaKind.AUDIO);
        var candidate = new IceCandidateInit("candidate:1 1 udp 2122260223 127.0.0.1 5000 typ host",
                Optional.of("0"), java.util.OptionalInt.of(0), Optional.empty());
        assertThrows(InvalidStateException.class, () -> b.pc().addIceCandidate(candidate));
        var offer = a.pc().createOffer();
        a.pc().setLocalDescription(offer);
        b.pc().setRemoteDescription(offer);
        b.pc().addIceCandidate(candidate);
        assertThrows(OperationErrorException.class, () -> b.pc().addIceCandidate(new IceCandidateInit(
                candidate.candidate(), Optional.of("unknown"), java.util.OptionalInt.empty(), Optional.empty())));
        assertThrows(OperationErrorException.class, () -> b.pc().addIceCandidate(new IceCandidateInit(
                candidate.candidate(), Optional.empty(), java.util.OptionalInt.of(7), Optional.empty())));
    }

    @Test
    @DisplayName("a section the answerer rejects with port 0 stops the offerer's transceiver")
    void rejectedSection() {
        var a = peer();
        var b = peer();
        // the rejected section is not the answerer-tagged one, which carries the group's transport attributes
        a.pc().addTransceiver(MediaKind.AUDIO);
        var video = a.pc().addTransceiver(MediaKind.VIDEO);
        var offer = a.pc().createOffer();
        a.pc().setLocalDescription(offer);
        b.pc().setRemoteDescription(offer);
        var answer = b.pc().createAnswer().sdp();
        var rejected = answer.replaceFirst("m=video 9 ", "m=video 0 ");
        a.pc().setRemoteDescription(JsepDescription.answer(rejected));
        assertEquals(SignalingState.STABLE, a.pc().signalingState());
        assertEquals(Optional.of(TransceiverDirection.STOPPED), video.currentDirection());
    }

    @Test
    @DisplayName("stopping a transceiver while an offer is pending takes effect at the next exchange")
    void stopDuringNegotiation() {
        var a = peer();
        var b = peer();
        var transceiver = a.pc().addTransceiver(MediaKind.AUDIO);
        negotiate(a, b);
        var offer = a.pc().createOffer();
        a.pc().setLocalDescription(offer);
        transceiver.stop();
        b.pc().setRemoteDescription(offer);
        var answer = b.pc().createAnswer();
        b.pc().setLocalDescription(answer);
        a.pc().setRemoteDescription(answer);
        assertTrue(a.pc().getTransceivers().contains(transceiver), "the exchange in flight did not carry the stop");
        negotiate(a, b);
        assertFalse(a.pc().getTransceivers().contains(transceiver), "the next exchange rejects and removes it");
    }

    @Test
    @DisplayName("a subsequent offer that removes or renames a section is refused, one that recycles a rejected "
            + "section is not")
    void subsequentOffers() {
        var a = peer();
        var b = peer();
        a.pc().addTransceiver(MediaKind.AUDIO);
        var video = a.pc().addTransceiver(MediaKind.VIDEO);
        negotiate(a, b);
        var offer = a.pc().createOffer().sdp();
        var videoStart = offer.indexOf("m=video");
        var truncated = offer.substring(0, videoStart).replace("a=group:BUNDLE 0 1", "a=group:BUNDLE 0");
        assertThrows(OperationErrorException.class, () -> b.pc().setRemoteDescription(
                JsepDescription.offer(truncated)));
        var renamed = offer.replace("a=mid:1\r\n", "a=mid:x\r\n").replace("a=group:BUNDLE 0 1", "a=group:BUNDLE 0 x");
        assertThrows(OperationErrorException.class, () -> b.pc().setRemoteDescription(
                JsepDescription.offer(renamed)));
        assertEquals(SignalingState.STABLE, b.pc().signalingState());
        video.stop();
        negotiate(a, b);
        a.pc().addTransceiver(MediaKind.VIDEO);
        var recycled = a.pc().createOffer();
        a.pc().setLocalDescription(recycled);
        b.pc().setRemoteDescription(recycled);
        assertEquals(SignalingState.HAVE_REMOTE_OFFER, b.pc().signalingState());
    }

    @Test
    @DisplayName("a remote offer with no media sections is answered with none")
    void emptyOffer() {
        var b = peer();
        var empty = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n";
        b.pc().setRemoteDescription(JsepDescription.offer(empty));
        var answer = b.pc().createAnswer();
        b.pc().setLocalDescription(answer);
        assertTrue(Peers.parse(answer).media().isEmpty());
        assertEquals(List.of(), b.pc().getTransceivers());
    }
}
