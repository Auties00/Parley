package com.github.auties00.parley.peer;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the handle of a transceiver a remote offer created once that offer is rolled back: webrtc-pc stops the
/// transceiver before it removes it, so the handle the track event gave the application reads as stopped and refuses
/// further use.
@DisplayName("rollback of the remote offer that created a transceiver")
class RollbackStopsTransceiverTest {
    @Test
    @DisplayName("stops the removed transceiver: no mid, STOPPED directions, and it refuses a direction, a track and parameters")
    void stopsRemoved() throws ReflectiveOperationException {
        var a = peer();
        var b = peer();
        a.pc().addTrack(LocalTrack.audio("mic"), List.of());
        b.pc().setRemoteDescription(a.pc().createOffer());
        var transceiver = b.drain().stream().filter(PeerConnectionEvent.Track.class::isInstance)
                .map(event -> ((PeerConnectionEvent.Track) event).transceiver()).findFirst().orElseThrow();
        assertEquals(TransceiverDirection.RECVONLY, transceiver.direction());
        assertEquals(Optional.of("0"), transceiver.mid());
        var parameters = transceiver.sender().getParameters();
        b.pc().setRemoteDescription(JsepDescription.rollback());
        assertEquals(SignalingState.STABLE, b.pc().signalingState());
        assertFalse(b.pc().getTransceivers().contains(transceiver));
        assertTrue(transceiver.receiver().track().isEnded());
        assertEquals(TransceiverDirection.STOPPED, transceiver.direction());
        assertEquals(Optional.of(TransceiverDirection.STOPPED), transceiver.currentDirection());
        assertEquals(Optional.empty(), transceiver.mid());
        assertThrows(InvalidStateException.class, () -> transceiver.setDirection(TransceiverDirection.SENDRECV));
        var late = LocalTrack.audio("late");
        assertThrows(InvalidStateException.class, () -> transceiver.sender().replaceTrack(late));
        assertThrows(InvalidStateException.class, () -> transceiver.sender().setParameters(parameters));
        var sinks = LocalTrack.class.getDeclaredField("sinks");
        sinks.setAccessible(true);
        assertEquals(0, ((java.util.Collection<?>) sinks.get(late)).size(), "no track is attached to the dead sender");
        b.pc().close();
        a.pc().close();
    }

    @Test
    @DisplayName("keeps a transceiver addTrack used, without its section and still usable")
    void keepsUsedByAddTrack() {
        var a = peer();
        var b = peer();
        a.pc().addTrack(LocalTrack.audio("mic"), List.of());
        b.pc().setRemoteDescription(a.pc().createOffer());
        var sender = b.pc().addTrack(LocalTrack.audio("reply"), List.of());
        var transceiver = b.pc().getTransceivers().getFirst();
        assertEquals(sender, transceiver.sender(), "addTrack reused the transceiver the offer created");
        b.pc().setRemoteDescription(JsepDescription.rollback());
        assertTrue(b.pc().getTransceivers().contains(transceiver));
        assertEquals(Optional.empty(), transceiver.mid());
        assertEquals(TransceiverDirection.SENDRECV, transceiver.direction());
        transceiver.setDirection(TransceiverDirection.SENDONLY);
        b.pc().close();
        a.pc().close();
    }
}
