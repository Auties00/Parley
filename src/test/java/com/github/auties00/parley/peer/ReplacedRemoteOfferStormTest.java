package com.github.auties00.parley.peer;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/// A remote offer applied in `HAVE_REMOTE_OFFER`, which webrtc-pc allows, replaces one whose sections it does not
/// carry. The transceivers the replaced offer created for those sections must not outlive it with tags no
/// description has a section for: no offer covers them and the negotiation-needed check never accepts them, so
/// every exchange would return to `STABLE` still needing a negotiation.
@DisplayName("a remote offer replaced before it is answered")
class ReplacedRemoteOfferStormTest {
    @Test
    @DisplayName("drops the transceivers only the replaced offer carried, and the negotiations it calls for settle")
    void settles() {
        var a = peer();
        var b = peer();
        a.pc().addTrack(LocalTrack.audio("mic"), List.of("s"));
        var camera = a.pc().addTrack(LocalTrack.video("cam"), List.of("s"));
        var first = a.pc().createOffer();
        a.pc().setLocalDescription(first);
        b.pc().setRemoteDescription(first);
        // the offerer rolls its offer back, drops the camera and offers again; the answerer has the first offer
        a.pc().setLocalDescription(JsepDescription.rollback());
        a.pc().removeTrack(camera);
        a.pc().getTransceivers().get(1).stop();
        var second = a.pc().createOffer();
        a.pc().setLocalDescription(second);
        b.pc().setRemoteDescription(second);
        assertEquals(List.of("2"), b.pc().getTransceivers().stream().map(t -> t.mid().orElse(null)).toList(),
                "the answerer keeps only the transceiver of the offer it holds");
        var answer = b.pc().createAnswer();
        b.pc().setLocalDescription(answer);
        a.pc().setRemoteDescription(answer);
        b.drain();

        // an application answers NegotiationNeeded with an offer; a few rounds must be enough
        var rounds = 0;
        while (b.pc().signalingState() == SignalingState.STABLE && needs(b) && rounds < 5) {
            negotiate(b, a);
            rounds++;
        }
        var events = b.drain().stream().filter(PeerConnectionEvent.NegotiationNeeded.class::isInstance).count();
        assertFalse(needs(b), "the answerer still needs a negotiation after " + rounds + " offers of its own, with "
                + events + " NegotiationNeeded events; its transceivers: " + b.pc().getTransceivers());
        assertEquals(SignalingState.STABLE, b.pc().signalingState());
    }

    /// {@return whether `peer` needs a negotiation, as its negotiation-needed check answers}
    private static boolean needs(Peers.Peer peer) {
        synchronized (peer.pc().lock()) {
            try {
                var field = PeerConnection.class.getDeclaredField("engine");
                field.setAccessible(true);
                return ((JsepEngine) field.get(peer.pc())).isNegotiationNeeded();
            } catch (ReflectiveOperationException exception) {
                throw new AssertionError(exception);
            }
        }
    }
}
