package com.github.auties00.parley.it;

import com.github.auties00.parley.ice.IceCandidateType;
import com.github.auties00.parley.datachannel.DataChannelMessage;
import com.github.auties00.parley.ice.IceServer;
import com.github.auties00.parley.ice.IceTransportPolicy;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.stats.IceCandidatePairStats;
import com.github.auties00.parley.stats.IceCandidateStats;
import com.github.auties00.parley.stats.TransportStats;
import com.github.auties00.parley.turn.TestCertificates;
import com.github.auties00.parley.turn.TestTurnServer;
import com.github.auties00.parley.turn.TurnTransport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

import static com.github.auties00.parley.it.Loopback.connect;
import static com.github.auties00.parley.it.Loopback.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Runs `setConfiguration` end to end: new ICE servers and a relay-only policy set on a connected peer reach its ICE
/// agent at the next ICE restart.
@DisplayName("setConfiguration on a connected peer")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class ConfigurationUpdateTest {
    @Test
    @DisplayName("gathers from the new TURN server and signals relayed candidates only after a switch to RELAY and an ICE restart")
    void relaySwitch() throws Exception {
        try (var server = TestTurnServer.start()) {
            var context = TestCertificates.clientContext();
            try (var a = peer(builder -> builder.networkStack(LoopbackOnlyStack.create(context)));
                 var b = peer(builder -> builder.networkStack(LoopbackOnlyStack.create(context)))) {
                var channel = a.pc.createDataChannel("switch");
                connect(a, b);
                var current = a.pc.getConfiguration();
                var turn = new IceServer(List.of(server.turnUri(TurnTransport.UDP)),
                        Optional.of(TestTurnServer.USERNAME), Optional.of(TestTurnServer.PASSWORD));
                a.pc.setConfiguration(current.toBuilder().iceServers(List.of(turn))
                        .iceTransportPolicy(IceTransportPolicy.RELAY).threadFactory(current.threadFactory())
                        .clock(current.clock()).build());
                a.pc.restartIce();
                a.pc.setLocalDescription(a.pc.createOffer());
                var offer = a.gatheredDescription();
                var candidates = offer.sdp().lines().filter(line -> line.startsWith("a=candidate:")).toList();
                assertFalse(candidates.isEmpty(), "the restart gathered candidates");
                assertTrue(candidates.stream().allMatch(line -> line.contains(" typ relay")),
                        "only relayed candidates are signalled: " + candidates);
                b.pc.setRemoteDescription(offer);
                b.pc.setLocalDescription(b.pc.createAnswer());
                a.pc.setRemoteDescription(b.gatheredDescription());
                var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
                var type = Optional.<IceCandidateType>empty();
                while (System.nanoTime() < deadline) {
                    var stats = a.pc.getStats();
                    type = stats.all(TransportStats.class).getFirst().selectedCandidatePairId()
                            .flatMap(id -> stats.get(id, IceCandidatePairStats.class))
                            .flatMap(pair -> stats.get(pair.localCandidateId(), IceCandidateStats.class))
                            .map(IceCandidateStats::candidateType);
                    if (type.equals(Optional.of(IceCandidateType.RELAY))) {
                        break;
                    }
                    Thread.sleep(20);
                }
                assertEquals(Optional.of(IceCandidateType.RELAY), type);
                assertTrue(server.allocations() >= 1);
                assertTrue(channel.awaitOpen(Loopback.TIMEOUT));
                channel.send("relayed");
                var remote = b.await(PeerConnectionEvent.RemoteDataChannel.class, event -> true).channel();
                assertEquals(new DataChannelMessage.Text("relayed"), remote.receive(Loopback.TIMEOUT).orElseThrow());
            }
        }
    }
}
