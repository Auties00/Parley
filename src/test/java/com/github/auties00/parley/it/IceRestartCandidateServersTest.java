package com.github.auties00.parley.it;

import com.github.auties00.parley.ice.IceCandidateType;
import com.github.auties00.parley.ice.IceServer;
import com.github.auties00.parley.peer.PeerConnection;
import com.github.auties00.parley.stats.IceCandidateStats;
import com.github.auties00.parley.turn.TestTurnServer;
import com.github.auties00.parley.turn.TurnTransport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

import static com.github.auties00.parley.it.Loopback.connect;
import static com.github.auties00.parley.it.Loopback.negotiate;
import static com.github.auties00.parley.it.Loopback.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the record of the server each local candidate came from across ICE restarts: every restart reports the
/// server-derived candidates again under the new username fragment, and the record keeps only the generations the
/// statistics can still name.
@DisplayName("candidate servers across ICE restarts")
@Timeout(value = 180, unit = TimeUnit.SECONDS)
class IceRestartCandidateServersTest {
    /// {@return how many candidates the backend of `pc` remembers a server for}
    private static int remembered(PeerConnection pc) throws ReflectiveOperationException {
        var backendField = PeerConnection.class.getDeclaredField("backend");
        backendField.setAccessible(true);
        var backend = backendField.get(pc);
        var serversField = backend.getClass().getDeclaredField("candidateServers");
        serversField.setAccessible(true);
        var total = 0;
        for (var servers : ((Map<?, ?>) serversField.get(backend)).values()) {
            total += servers instanceof Map<?, ?> ofTransport ? ofTransport.size() : 1;
        }
        return total;
    }

    @Test
    @DisplayName("remembers the servers of three generations at most after many restarts, and still reports the relay's URL")
    void bounded() throws Exception {
        try (var server = TestTurnServer.start()) {
            var turn = new IceServer(List.of(server.turnUri(TurnTransport.UDP)),
                    Optional.of(TestTurnServer.USERNAME), Optional.of(TestTurnServer.PASSWORD));
            try (var a = peer(builder -> builder.iceServers(List.of(turn))); var b = peer()) {
                a.pc.createDataChannel("restart");
                connect(a, b);
                var perGeneration = remembered(a.pc);
                assertTrue(perGeneration > 0, "the TURN server gave candidates");
                for (var round = 0; round < 12; round++) {
                    a.pc.restartIce();
                    negotiate(a, b);
                }
                assertTrue(remembered(a.pc) <= 3 * perGeneration, "after 12 restarts the record holds "
                        + remembered(a.pc) + " candidates, " + perGeneration + " per generation");
                var relays = a.pc.getStats().all(IceCandidateStats.class).stream()
                        .filter(stats -> !stats.remote() && stats.candidateType() == IceCandidateType.RELAY).toList();
                assertTrue(!relays.isEmpty(), "the relayed candidate is reported");
                for (var relay : relays) {
                    assertEquals(Optional.of(server.turnUri(TurnTransport.UDP).toString()), relay.url());
                }
            }
        }
    }
}
