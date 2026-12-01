package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;

import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers what a provisional answer leaves running until the final one: its transports are the reference the final
/// answer is compared with (RFC 9429 sections 5.10 and 5.11), candidates trickled after it reach them, and a track
/// it muted by not receiving unmutes once the final answer receives.
@DisplayName("provisional answers")
class ProvisionalAnswerTest {
    private static final String CANDIDATE = "candidate:1 1 udp 2122260223 192.0.2.1 5000 typ host";

    /// {@return an offerer with a data channel and its applied offer}
    private static Peers.Peer offerer() {
        var a = peer();
        a.pc().createDataChannel("chat");
        a.pc().setLocalDescription(a.pc().createOffer());
        return a;
    }

    /// {@return the answer of a new peer to the pending offer of `a`, applied on that peer}
    private static String answerOf(Peers.Peer a) {
        var b = peer();
        b.pc().setRemoteDescription(a.pc().pendingLocalDescription().orElseThrow());
        var answer = b.pc().createAnswer();
        b.pc().setLocalDescription(answer);
        return answer.sdp();
    }

    /// {@return `sdp` with another certificate fingerprint}
    private static String otherFingerprint(String sdp) {
        var changed = sdp.replace("a=fingerprint:sha-256 00:", "a=fingerprint:sha-256 01:");
        assertFalse(changed.equals(sdp), "the description carries the fake backend's fingerprint");
        return changed;
    }

    @Test
    @DisplayName("restarts DTLS for a final answer of another peer, with its own fingerprint and ICE credentials")
    void forkedAnswer() {
        var a = offerer();
        a.pc().setRemoteDescription(JsepDescription.pranswer(answerOf(a)));
        var first = a.backend().last().transports().getFirst();
        assertFalse(first.dtlsRestart());
        var second = otherFingerprint(answerOf(a));
        a.pc().setRemoteDescription(JsepDescription.answer(second));
        assertEquals(SignalingState.STABLE, a.pc().signalingState());
        var applied = a.backend().last().transports().getFirst();
        assertFalse(applied.remote().equals(first.remote()), "the second answerer has its own ICE credentials");
        assertTrue(applied.dtlsRestart(), "the association with the first answerer is replaced");
    }

    @Test
    @DisplayName("keeps the DTLS association for a final answer that repeats the provisional one")
    void sameAnswer() {
        var a = offerer();
        var answer = answerOf(a);
        a.pc().setRemoteDescription(JsepDescription.pranswer(answer));
        a.pc().setRemoteDescription(JsepDescription.answer(answer));
        assertFalse(a.backend().last().transports().getFirst().dtlsRestart());
        // the next exchange compares with the final answer again, not with the provisional one
        var b = peer();
        var offer = a.pc().createOffer();
        a.pc().setLocalDescription(offer);
        assertEquals(SignalingState.HAVE_LOCAL_OFFER, a.pc().signalingState());
        b.pc().setRemoteDescription(offer);
    }

    @Test
    @DisplayName("refuses, changing nothing, an answer that changes the fingerprint after the provisional one without new ICE credentials")
    void fingerprintWithoutCredentials() {
        var a = offerer();
        var answer = answerOf(a);
        a.pc().setRemoteDescription(JsepDescription.pranswer(answer));
        var applied = a.backend().applied.size();
        assertThrows(OperationErrorException.class,
                () -> a.pc().setRemoteDescription(JsepDescription.answer(otherFingerprint(answer))));
        assertThrows(OperationErrorException.class,
                () -> a.pc().setRemoteDescription(JsepDescription.pranswer(otherFingerprint(answer))));
        assertEquals(SignalingState.HAVE_REMOTE_PRANSWER, a.pc().signalingState());
        assertEquals(applied, a.backend().applied.size());
        a.pc().setRemoteDescription(JsepDescription.answer(answer));
        assertEquals(SignalingState.STABLE, a.pc().signalingState());
    }

    @Test
    @DisplayName("hands the candidates trickled after a provisional answer to the transports it started, on both sides")
    void trickleAfterProvisionalAnswer() {
        var a = offerer();
        var b = peer();
        b.pc().setRemoteDescription(a.pc().pendingLocalDescription().orElseThrow());
        var answer = b.pc().createAnswer();
        b.pc().setLocalDescription(JsepDescription.pranswer(answer.sdp()));
        a.pc().setRemoteDescription(JsepDescription.pranswer(answer.sdp()));
        for (var side : List.of(a, b)) {
            var transport = side.backend().last().transports().getFirst().id();
            side.pc().addIceCandidate(new IceCandidateInit(CANDIDATE, Optional.empty(), OptionalInt.of(0),
                    Optional.empty()));
            assertEquals(List.of(transport), side.backend().remoteCandidates.stream()
                    .map(java.util.Map.Entry::getKey).toList(), "the candidate reaches the running transport");
            side.pc().addIceCandidate(new IceCandidateInit("", Optional.empty(), OptionalInt.of(0),
                    Optional.empty()));
            assertEquals(List.of(transport), side.backend().endedCandidates);
        }
    }

    @Test
    @DisplayName("unmutes, on the next packet, a track a provisional answer that does not receive muted, once the final answer receives")
    void unmutesAfterFinalAnswer() throws Exception {
        var a = peer();
        var b = peer();
        a.pc().addTrack(LocalTrack.audio("mic"), List.of());
        var offer = a.pc().createOffer();
        a.pc().setLocalDescription(offer);
        b.pc().setRemoteDescription(offer);
        var transceiver = b.pc().getTransceivers().getFirst();
        var track = transceiver.receiver().track();
        transceiver.setDirection(TransceiverDirection.INACTIVE);
        b.pc().setLocalDescription(JsepDescription.pranswer(b.pc().createAnswer().sdp()));
        track.received();
        assertTrue(track.isMuted(), "a provisional answer that does not receive expects no media");
        transceiver.setDirection(TransceiverDirection.RECVONLY);
        b.pc().setLocalDescription(b.pc().createAnswer());
        assertEquals(Optional.of(TransceiverDirection.RECVONLY), transceiver.currentDirection());
        try (var events = track.events()) {
            assertTrue(track.isMuted(), "muted until media arrives");
            track.received();
            assertFalse(track.isMuted());
            assertEquals(Optional.of(new RemoteTrackEvent.Unmuted()), events.next(Duration.ofSeconds(5)));
        }
    }

    @Test
    @DisplayName("leaves a track muted when the final answer does not receive either")
    void staysMutedWithoutReceiving() {
        var a = peer();
        var b = peer();
        a.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.SENDRECV));
        var offer = a.pc().createOffer();
        a.pc().setLocalDescription(offer);
        b.pc().setRemoteDescription(offer);
        var transceiver = b.pc().getTransceivers().getFirst();
        transceiver.setDirection(TransceiverDirection.INACTIVE);
        b.pc().setLocalDescription(JsepDescription.pranswer(b.pc().createAnswer().sdp()));
        b.pc().setLocalDescription(b.pc().createAnswer());
        transceiver.receiver().track().received();
        assertTrue(transceiver.receiver().track().isMuted());
    }
}
