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

/// Covers a remote offer that rejects a negotiated section: webrtc-pc stops the transceiver when the remote
/// description is applied, not when the local answer completes the exchange.
@DisplayName("remote rejection of a section")
class RemoteRejectionTest {
    @Test
    @DisplayName("stops the transceiver, ends its track and stops its media as the remote offer applies")
    void stopsOnRemoteOffer() {
        var a = peer();
        var b = peer();
        var audio = a.pc().addTransceiver(MediaKind.AUDIO);
        a.pc().addTransceiver(MediaKind.VIDEO);
        negotiate(a, b);
        var remote = b.pc().getTransceivers().getFirst();
        assertEquals(Optional.of("0"), remote.mid());
        assertFalse(remote.receiver().track().isEnded());
        audio.stop();
        var offer = a.pc().createOffer();
        a.pc().setLocalDescription(offer);
        assertTrue(Peers.parse(offer).media().getFirst().isRejected());
        b.backend().stoppedMedia.clear();
        b.pc().setRemoteDescription(offer);
        assertEquals(Optional.of(TransceiverDirection.STOPPED), remote.currentDirection());
        assertEquals(TransceiverDirection.STOPPED, remote.direction());
        assertTrue(remote.receiver().track().isEnded(), "the receiver's track ends with the remote offer");
        assertEquals(List.of("0"), b.backend().stoppedMedia);
        assertTrue(b.pc().getTransceivers().contains(remote), "it stays listed until the negotiation is stable");
        b.pc().setLocalDescription(b.pc().createAnswer());
        assertFalse(b.pc().getTransceivers().contains(remote));
        assertTrue(Peers.parse(b.pc().currentLocalDescription().orElseThrow()).media().getFirst().isRejected());
    }

    @Test
    @DisplayName("leaves the transceiver stopped when the remote offer is rolled back")
    void rollbackKeepsStopped() {
        var a = peer();
        var b = peer();
        var audio = a.pc().addTransceiver(MediaKind.AUDIO);
        a.pc().addTransceiver(MediaKind.VIDEO);
        negotiate(a, b);
        var remote = b.pc().getTransceivers().getFirst();
        audio.stop();
        var offer = a.pc().createOffer();
        b.pc().setRemoteDescription(offer);
        b.pc().setRemoteDescription(new JsepDescription(JsepType.ROLLBACK, ""));
        assertEquals(Optional.of(TransceiverDirection.STOPPED), remote.currentDirection());
        assertTrue(remote.receiver().track().isEnded());
    }

    @Test
    @DisplayName("refuses an answer with fewer media sections than the offer with an InvalidAccessException")
    void answerMissingSection() {
        var a = peer();
        var b = peer();
        a.pc().addTransceiver(MediaKind.AUDIO);
        a.pc().addTransceiver(MediaKind.VIDEO);
        var offer = a.pc().createOffer();
        a.pc().setLocalDescription(offer);
        b.pc().setRemoteDescription(offer);
        var answer = b.pc().createAnswer().sdp();
        var truncated = answer.substring(0, answer.lastIndexOf("m=video"));
        assertThrows(InvalidAccessException.class,
                () -> a.pc().setRemoteDescription(JsepDescription.answer(truncated)));
        assertEquals(SignalingState.HAVE_LOCAL_OFFER, a.pc().signalingState());
    }
}
