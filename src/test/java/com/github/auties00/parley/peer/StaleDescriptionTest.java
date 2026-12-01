package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// Applies local descriptions created before the session changed, the perfect-negotiation race where a remote offer is
/// handled between `createOffer` or `createAnswer` and `setLocalDescription`.
@DisplayName("stale local descriptions")
class StaleDescriptionTest {
    @Test
    @DisplayName("refuses an offer created before a remote offer was answered, keeping the session")
    void staleOffer() {
        var a = peer();
        var b = peer();
        a.pc().addTrack(LocalTrack.audio("mic"), List.of("s"));
        var stale = a.pc().createOffer();
        b.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.SENDRECV));
        b.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.SENDRECV));
        negotiate(b, a);
        assertThrows(InvalidModificationException.class, () -> a.pc().setLocalDescription(stale));
        assertEquals(SignalingState.STABLE, a.pc().signalingState());
        negotiate(a, b);
        assertEquals(SignalingState.STABLE, b.pc().signalingState());
    }

    @Test
    @DisplayName("refuses an offer whose exchange already completed, which no longer describes the transceivers")
    void completedOffer() {
        var a = peer();
        var b = peer();
        var sender = a.pc().addTrack(LocalTrack.audio("mic"), List.of("st"));
        var offer = a.pc().createOffer();
        a.pc().setLocalDescription(offer);
        b.pc().setRemoteDescription(offer);
        var answer = b.pc().createAnswer();
        b.pc().setLocalDescription(answer);
        a.pc().setRemoteDescription(answer);
        a.pc().removeTrack(sender);
        assertThrows(InvalidModificationException.class, () -> a.pc().setLocalDescription(offer));
        assertEquals(SignalingState.STABLE, a.pc().signalingState());
        assertEquals(SignalingState.STABLE, b.pc().signalingState());
        negotiate(a, b);
        assertEquals(SignalingState.STABLE, a.pc().signalingState());
    }

    @Test
    @DisplayName("refuses an answer created for an earlier remote offer, keeping the pending one")
    void staleAnswer() {
        var a = peer();
        var b = peer();
        a.pc().addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.SENDRECV));
        var first = a.pc().createOffer();
        a.pc().setLocalDescription(first);
        b.pc().setRemoteDescription(first);
        var stale = b.pc().createAnswer();
        a.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.SENDRECV));
        var second = a.pc().createOffer();
        a.pc().setLocalDescription(second);
        b.pc().setRemoteDescription(second);
        assertThrows(InvalidModificationException.class, () -> b.pc().setLocalDescription(stale));
        assertEquals(SignalingState.HAVE_REMOTE_OFFER, b.pc().signalingState());
        var answer = b.pc().createAnswer();
        b.pc().setLocalDescription(answer);
        a.pc().setRemoteDescription(answer);
        assertEquals(2, b.pc().getTransceivers().stream()
                .filter(transceiver -> transceiver.currentDirection().isPresent()).count());
    }
}
