package com.github.auties00.parley.peer;

import com.github.auties00.parley.ice.IceGatheringState;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static com.github.auties00.parley.peer.Peers.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers when the candidates of a local description are raised: a transport that reports them while
/// `setLocalDescription` is still applying the description has them held until the description is applied, so an
/// application never sees a candidate of a description it cannot have sent yet.
@DisplayName("local candidate event order")
class LocalCandidateOrderTest {
    @Test
    @DisplayName("raises the candidates and the end of candidates a transport reports during setLocalDescription once the call applied the description, in order")
    void heldUntilApplied() {
        var a = peer();
        var b = peer();
        a.pc().createDataChannel("chat");
        var offer = a.pc().createOffer();
        a.pc().setLocalDescription(offer);
        b.pc().setRemoteDescription(offer);
        var answer = b.pc().createAnswer();
        b.drain();
        var during = new ArrayList<PeerConnectionEvent>();
        b.backend().onApply = () -> {
            var transport = b.backend().gathering.getLast().getKey();
            b.backend().listener.onGatheringState(transport, IceGatheringState.GATHERING);
            b.backend().listener.onLocalCandidate(transport, "1 1 udp 2122260223 192.0.2.1 5000 typ host",
                    Optional.empty(), Optional.empty());
            b.backend().listener.onLocalCandidate(transport, "2 1 udp 2122260222 192.0.2.2 5000 typ host",
                    Optional.empty(), Optional.empty());
            b.backend().listener.onGatheringState(transport, IceGatheringState.COMPLETE);
            during.addAll(b.drain());
        };
        b.pc().setLocalDescription(answer);
        assertTrue(during.stream().noneMatch(event -> event instanceof PeerConnectionEvent.IceCandidateGathered
                || event instanceof PeerConnectionEvent.EndOfCandidates), "no candidate before the call ends: " + during);
        assertTrue(during.contains(new PeerConnectionEvent.IceGatheringStateChanged(IceGatheringState.GATHERING)),
                "the gathering state that precedes the candidates is not held: " + during);
        var after = b.drain().stream().map(event -> switch (event) {
            case PeerConnectionEvent.IceCandidateGathered gathered -> gathered.candidate().isEndOfCandidates()
                    ? "end" : gathered.candidate().candidate().substring("candidate:".length(), 11);
            case PeerConnectionEvent.IceGatheringStateChanged changed -> changed.state().toString();
            case PeerConnectionEvent.EndOfCandidates _ -> "all";
            default -> "";
        }).filter(name -> !name.isEmpty()).toList();
        assertEquals(List.of("1", "2", "end", "COMPLETE", "all"), after);
        var local = b.pc().localDescription().orElseThrow().sdp();
        assertTrue(local.contains("a=candidate:1 1 udp") && local.contains("a=end-of-candidates"), local);
    }
}
