package com.github.auties00.parley.peer;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The username fragment of an end of candidates for every media section: one that no applied remote description
/// carries fails with [OperationErrorException] and ends nothing, one the remote description carries ends it.
@DisplayName("end of candidates username fragment")
class EndOfCandidatesUfragTest {
    private static IceCandidateInit end(String ufrag) {
        return new IceCandidateInit("", Optional.empty(), OptionalInt.empty(), Optional.of(ufrag));
    }

    private static String remoteUfrag(Peers.Peer peer) {
        return peer.pc().remoteDescription().orElseThrow().sdp().lines()
                .filter(line -> line.startsWith("a=ice-ufrag:"))
                .findFirst().orElseThrow().substring("a=ice-ufrag:".length()).strip();
    }

    @Test
    @DisplayName("an unknown username fragment is refused and ends no section")
    void unknownUfrag() {
        var a = peer();
        var b = peer();
        a.pc().addTrack(LocalTrack.audio("mic"), List.of());
        a.pc().createDataChannel("chat");
        negotiate(a, b);
        assertThrowsExactly(OperationErrorException.class, () -> a.pc().addIceCandidate(end("stale0")));
        assertFalse(a.pc().remoteDescription().orElseThrow().sdp().contains("a=end-of-candidates"));
    }

    @Test
    @DisplayName("the remote description's username fragment ends its candidates")
    void knownUfrag() {
        var a = peer();
        var b = peer();
        a.pc().addTrack(LocalTrack.audio("mic"), List.of());
        a.pc().createDataChannel("chat");
        negotiate(a, b);
        var ufrag = remoteUfrag(a);
        assertDoesNotThrow(() -> a.pc().addIceCandidate(end(ufrag)));
        assertTrue(a.pc().remoteDescription().orElseThrow().sdp().contains("a=end-of-candidates"));
    }

    @Test
    @DisplayName("the current username fragment is still accepted while a pending offer restarts ICE")
    void lateUfrag() {
        var a = peer();
        var b = peer();
        a.pc().addTrack(LocalTrack.audio("mic"), List.of());
        negotiate(a, b);
        var old = remoteUfrag(a);
        b.pc().restartIce();
        var offer = b.pc().createOffer();
        b.pc().setLocalDescription(offer);
        a.pc().setRemoteDescription(offer);
        assertDoesNotThrow(() -> a.pc().addIceCandidate(end(old)));
        assertThrowsExactly(OperationErrorException.class, () -> a.pc().addIceCandidate(end("stale0")));
    }
}
