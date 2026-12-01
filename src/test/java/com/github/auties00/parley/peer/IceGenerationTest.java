package com.github.auties00.parley.peer;

import com.github.auties00.parley.ice.IceGatheringState;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static com.github.auties00.parley.peer.Peers.negotiate;
import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that each ICE generation keeps its own candidates across ICE restarts and rollbacks: the trickled remote
/// candidates and end of candidates of a replaced generation never reach the next one, and a rolled-back restart
/// offer leaves the local gathering where it was.
@DisplayName("ICE generations")
class IceGenerationTest {
    private static final String OLD = "candidate:1 1 udp 1 192.0.2.7 4000 typ host";
    private static final String NEW = "candidate:2 1 udp 1 192.0.2.8 4000 typ host";

    @Test
    @DisplayName("starts a remote ICE restart without the old candidates or end of candidates")
    void remoteRestart() {
        var a = peer();
        var b = peer();
        a.pc().addTrack(LocalTrack.audio("mic"), List.of());
        negotiate(a, b);
        a.pc().addIceCandidate(IceCandidateInit.of(OLD, "0"));
        a.pc().addIceCandidate(IceCandidateInit.endOfCandidates());
        assertTrue(a.pc().remoteDescription().orElseThrow().sdp().contains("a=end-of-candidates"));
        b.pc().restartIce();
        negotiate(b, a);
        var transport = a.backend().last().transports().getFirst();
        assertEquals(List.of(), transport.remoteCandidates());
        assertFalse(transport.remoteComplete(), "the new generation has not ended its candidates");
        var remote = a.pc().remoteDescription().orElseThrow().sdp();
        assertFalse(remote.contains("192.0.2.7"), remote);
        assertFalse(remote.contains("a=end-of-candidates"), remote);
    }

    @Test
    @DisplayName("drops the candidates trickled into a rolled-back remote restart offer")
    void remoteRollback() {
        var a = peer();
        var b = peer();
        a.pc().addTrack(LocalTrack.audio("mic"), List.of());
        negotiate(a, b);
        a.pc().addIceCandidate(IceCandidateInit.of(OLD, "0"));
        b.pc().restartIce();
        var offer = b.pc().createOffer();
        b.pc().setLocalDescription(offer);
        a.pc().setRemoteDescription(offer);
        a.pc().addIceCandidate(IceCandidateInit.of(NEW, "0"));
        a.pc().addIceCandidate(IceCandidateInit.endOfCandidates());
        a.pc().setRemoteDescription(JsepDescription.rollback());
        var remote = a.pc().remoteDescription().orElseThrow().sdp();
        assertTrue(remote.contains("192.0.2.7"), "the current generation keeps its candidates");
        assertFalse(remote.contains("192.0.2.8"), remote);
        assertFalse(remote.contains("a=end-of-candidates"), remote);
    }

    @Test
    @DisplayName("cancels the ICE restart of a rolled-back local offer and keeps the restart request")
    void localRollback() {
        var a = peer();
        var b = peer();
        a.pc().addTrack(LocalTrack.audio("mic"), List.of());
        negotiate(a, b);
        var transport = a.backend().gathering.getFirst().getKey();
        var before = a.backend().gathering.getFirst().getValue();
        a.backend().listener.onLocalCandidate(transport, "1 1 udp 2122260223 192.0.2.1 5000 typ host",
                Optional.empty(), Optional.empty());
        a.backend().listener.onGatheringState(transport, IceGatheringState.COMPLETE);
        a.pc().restartIce();
        a.pc().setLocalDescription(a.pc().createOffer());
        assertEquals(2, a.backend().gathering.size(), "the offer restarts gathering");
        a.pc().setLocalDescription(JsepDescription.rollback());
        assertEquals(List.of(java.util.Map.entry(transport, before)), a.backend().cancelledRestarts);
        var local = a.pc().localDescription().orElseThrow().sdp();
        assertTrue(local.contains("a=candidate:1 1 udp 2122260223 192.0.2.1 5000 typ host"), local);
        assertTrue(local.contains("a=end-of-candidates"), local);
        assertTrue(a.pc().createOffer().sdp().lines().noneMatch(line -> line.equals("a=ice-ufrag:"
                + before.usernameFragment())), "the requested restart still waits for an offer");
        a.backend().listener.onLocalCandidate(transport, "3 1 udp 2122260223 192.0.2.3 5000 typ host ufrag zzzz",
                Optional.empty(), Optional.empty());
        assertFalse(a.pc().localDescription().orElseThrow().sdp().contains("192.0.2.3"),
                "a candidate of the abandoned generation is ignored");
    }
}
