package com.github.auties00.parley.ice;

import com.github.auties00.parley.datachannel.DataChannelMessage;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.peer.Configuration;
import com.github.auties00.parley.peer.PeerConnection;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.PeerConnectionState;
import com.github.auties00.parley.turn.TestTurnServer;
import com.github.auties00.parley.turn.TurnTransport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A relay-only call that restarts ICE releases the TURN allocation of the pair it retained across each restart once
/// the new generation selects a pair of its own, so the server holds one allocation per peer however many restarts
/// the call goes through.
@DisplayName("ICE restart over TURN")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class RetainedRelayAllocationLeakTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer(IceServer turn) {
        return PeerConnection.create(Configuration.builder()
                .networkStack(NetworkStack.system(Thread.ofVirtual().factory()))
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .iceServers(List.of(turn))
                .iceTransportPolicy(IceTransportPolicy.RELAY)
                .build());
    }

    private static void negotiate(PeerConnection offerer, PeerConnection answerer) throws InterruptedException {
        offerer.setLocalDescription(offerer.createOffer());
        assertTrue(offerer.awaitIceGatheringComplete(TIMEOUT));
        answerer.setRemoteDescription(offerer.localDescription().orElseThrow());
        answerer.setLocalDescription(answerer.createAnswer());
        assertTrue(answerer.awaitIceGatheringComplete(TIMEOUT));
        offerer.setRemoteDescription(answerer.localDescription().orElseThrow());
    }

    @Test
    @DisplayName("releases the allocation of the pair retained across a restart once the new generation selects one")
    void restartsReleaseRetainedAllocations() throws Exception {
        try (var server = TestTurnServer.start()) {
            var turn = new IceServer(List.of(server.turnUri(TurnTransport.UDP)), Optional.of(TestTurnServer.USERNAME),
                    Optional.of(TestTurnServer.PASSWORD));
            try (var a = peer(turn); var b = peer(turn)) {
                var remoteChannel = new CompletableFuture<com.github.auties00.parley.datachannel.DataChannel>();
                b.addListener(event -> {
                    if (event instanceof PeerConnectionEvent.RemoteDataChannel(var channel)) {
                        remoteChannel.complete(channel);
                    }
                });
                var channel = a.createDataChannel("relayed");
                negotiate(a, b);
                assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
                assertTrue(b.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
                assertTrue(channel.awaitOpen(TIMEOUT));
                var remote = remoteChannel.get(20, TimeUnit.SECONDS);
                var active = new ArrayList<Integer>();
                active.add(server.activeAllocations());
                for (var round = 0; round < 3; round++) {
                    a.restartIce();
                    negotiate(a, b);
                    assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
                    channel.send("after restart " + round);
                    assertEquals(Optional.of(new DataChannelMessage.Text("after restart " + round)),
                            remote.receive(TIMEOUT));
                    // the new generation carries the data, so the retained pair is superseded: give the release time
                    var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
                    while (server.activeAllocations() > 2 && System.nanoTime() < deadline) {
                        Thread.sleep(100);
                    }
                    active.add(server.activeAllocations());
                }
                assertEquals(List.of(2, 2, 2, 2), active,
                        "allocations held on the server after the first connection and after each restart");
            }
        }
    }
}
