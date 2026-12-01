package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.parse;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

/// Covers how long a `restartIce()` request stands: a rollback never cancels it, and it asks for nothing when no
/// local description carries ICE credentials to replace.
@DisplayName("the restartIce request")
class IceRestartRequestTest {
    /// {@return the ICE username fragments of the first section of `description`}
    private static List<String> ufrag(JsepDescription description) {
        return parse(description).media().getFirst().attributes("ice-ufrag");
    }

    @ParameterizedTest(name = "implicit rollback: {0}")
    @ValueSource(booleans = {false, true})
    @DisplayName("made while a local offer is pending survives the rollback of that offer")
    void survivesRollback(boolean implicit) {
        var a = peer();
        var b = peer();
        a.pc().addTrack(LocalTrack.audio("mic"), List.of());
        negotiate(a, b);
        a.drain();
        var current = ufrag(a.pc().currentLocalDescription().orElseThrow());
        a.pc().setLocalDescription(a.pc().createOffer());
        a.pc().restartIce();
        assertEquals(0, a.count(PeerConnectionEvent.NegotiationNeeded.class), "not while an offer is pending");
        if (implicit) {
            var offer = b.pc().createOffer();
            b.pc().setLocalDescription(offer);
            a.pc().setRemoteDescription(offer);
            var answer = a.pc().createAnswer();
            a.pc().setLocalDescription(answer);
            b.pc().setRemoteDescription(answer);
        } else {
            a.pc().setLocalDescription(JsepDescription.rollback());
        }
        assertEquals(1, a.count(PeerConnectionEvent.NegotiationNeeded.class), "the request was lost");
        var restart = a.pc().createOffer();
        assertNotEquals(current, ufrag(restart), "the next offer restarts ICE");
        a.pc().setLocalDescription(restart);
        b.pc().setRemoteDescription(restart);
        var answer = b.pc().createAnswer();
        b.pc().setLocalDescription(answer);
        a.pc().setRemoteDescription(answer);
        assertEquals(0, a.count(PeerConnectionEvent.NegotiationNeeded.class), "the restart settled the request");
        a.pc().close();
        b.pc().close();
    }

    @Test
    @DisplayName("made before the offer stands again once that offer is rolled back")
    void standsAfterRolledBackRestart() {
        var a = peer();
        var b = peer();
        a.pc().addTrack(LocalTrack.audio("mic"), List.of());
        negotiate(a, b);
        a.drain();
        var current = ufrag(a.pc().currentLocalDescription().orElseThrow());
        a.pc().restartIce();
        assertEquals(1, a.count(PeerConnectionEvent.NegotiationNeeded.class));
        a.pc().setLocalDescription(a.pc().createOffer());
        a.pc().setLocalDescription(JsepDescription.rollback());
        assertEquals(1, a.count(PeerConnectionEvent.NegotiationNeeded.class));
        assertNotEquals(current, ufrag(a.pc().createOffer()));
        a.pc().close();
        b.pc().close();
    }

    @Test
    @DisplayName("asks for no negotiation on a connection without a local description")
    void nothingToRestart() {
        var a = peer();
        a.pc().restartIce();
        assertEquals(0, a.count(PeerConnectionEvent.NegotiationNeeded.class));
        a.pc().close();
    }

    @Test
    @DisplayName("asks for no negotiation when every section is rejected")
    void everySectionRejected() {
        var a = peer();
        var b = peer();
        var transceiver = a.pc().addTransceiver(MediaKind.AUDIO);
        negotiate(a, b);
        transceiver.stop();
        negotiate(a, b);
        a.drain();
        a.pc().restartIce();
        assertEquals(0, a.count(PeerConnectionEvent.NegotiationNeeded.class));
        a.pc().close();
        b.pc().close();
    }

    @Test
    @DisplayName("is settled by a description that rejects every section, which leaves no transport to restart")
    void settledByRejection() {
        var a = peer();
        var b = peer();
        var transceiver = a.pc().addTransceiver(MediaKind.AUDIO);
        negotiate(a, b);
        a.drain();
        a.pc().restartIce();
        transceiver.stop();
        assertEquals(1, a.count(PeerConnectionEvent.NegotiationNeeded.class));
        negotiate(a, b);
        assertEquals(0, a.count(PeerConnectionEvent.NegotiationNeeded.class), "the request never settles");
        a.pc().close();
        b.pc().close();
    }
}
