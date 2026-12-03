package com.github.auties00.parley.it;

import com.github.auties00.parley.datachannel.DataChannelMessage;
import com.github.auties00.parley.ice.IceServer;
import com.github.auties00.parley.ice.IceTransportPolicy;
import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.peer.Configuration;
import com.github.auties00.parley.peer.PeerConnection;
import com.github.auties00.parley.turn.MemoryTurnServer;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.PeerConnectionState;
import com.github.auties00.parley.turn.TestCertificates;
import com.github.auties00.parley.turn.TestTurnServer;
import com.github.auties00.parley.turn.TurnTransport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.net.InetAddress;
import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

import static com.github.auties00.parley.it.Loopback.connect;
import static com.github.auties00.parley.it.Loopback.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// An ICE restart gathers the server-reflexive and relayed candidates again, so it recovers a relay-only call whose
/// allocations expired and a call whose NAT rebound, where the candidates of the first gathering are dead.
@DisplayName("ICE restart gathers server candidates again")
@Timeout(value = 180, unit = TimeUnit.SECONDS)
class IceRestartRegatherTest {
    @ParameterizedTest(name = "TURN over {0}")
    @EnumSource(TurnTransport.class)
    @DisplayName("allocates again and reconnects a relay-only call whose allocations expired")
    void restartAllocatesAgain(TurnTransport transport) throws Exception {
        try (var server = TestTurnServer.start()) {
            server.grantLifetime(Duration.ofSeconds(3));
            var turn = new IceServer(List.of(server.turnUri(transport)), Optional.of(TestTurnServer.USERNAME),
                    Optional.of(TestTurnServer.PASSWORD));
            var context = TestCertificates.clientContext();
            try (var a = peer(builder -> builder.iceServers(List.of(turn)).iceTransportPolicy(IceTransportPolicy.RELAY)
                    .networkStack(LoopbackOnlyStack.create(context)));
                 var b = peer(builder -> builder.iceServers(List.of(turn)).iceTransportPolicy(IceTransportPolicy.RELAY)
                         .networkStack(LoopbackOnlyStack.create(context)))) {
                var audio = LocalTrack.audio("mic");
                a.pc.addTrack(audio, List.of("s"));
                var channel = a.pc.createDataChannel("dc");
                connect(a, b);
                var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
                var remoteChannel = b.await(PeerConnectionEvent.RemoteDataChannel.class, event -> true).channel();
                assertTrue(channel.awaitOpen(Loopback.TIMEOUT));
                try (var _ = PeerConnectionScenariosTest.audioWriter(audio)) {
                    PeerConnectionScenariosTest.assertFrames(remote, 10);
                    // every refresh is refused, so both clients see their 3 s allocations expire
                    server.failRefreshes(Integer.MAX_VALUE);
                    var deadline = System.nanoTime() + Duration.ofSeconds(40).toNanos();
                    while (a.pc.connectionState() == PeerConnectionState.CONNECTED && System.nanoTime() < deadline) {
                        Thread.sleep(100);
                    }
                    server.failRefreshes(0);
                    var allocationsBefore = server.allocations();
                    a.pc.restartIce();
                    a.pc.setLocalDescription(a.pc.createOffer());
                    assertTrue(a.pc.awaitIceGatheringComplete(Loopback.TIMEOUT));
                    b.pc.setRemoteDescription(a.pc.localDescription().orElseThrow());
                    b.pc.setLocalDescription(b.pc.createAnswer());
                    assertTrue(b.pc.awaitIceGatheringComplete(Loopback.TIMEOUT));
                    a.pc.setRemoteDescription(b.pc.localDescription().orElseThrow());
                    var reconnected = a.pc.awaitConnectionState(PeerConnectionState.CONNECTED, Duration.ofSeconds(30));
                    assertTrue(reconnected, "the restart did not reconnect (" + a.pc.connectionState() + "/"
                            + b.pc.connectionState() + "); allocations the restart made: "
                            + (server.allocations() - allocationsBefore));
                    channel.send("after");
                    assertEquals(new DataChannelMessage.Text("after"),
                            remoteChannel.receive(Duration.ofSeconds(10)).orElseThrow());
                    PeerConnectionScenariosTest.assertFrames(remote, 50);
                }
            }
        }
    }

    @Test
    @DisplayName("gathers a fresh server-reflexive candidate and reconnects two peers behind NATs after one NAT rebound")
    void restartAfterNatRebinding() throws Exception {
        var network = new MemoryNetworkStack.Network();
        var serverStack = new MemoryNetworkStack(network, List.of(address("198.51.100.50")));
        var natA = network.nat(InetAddress.ofLiteral("198.51.100.1"), MemoryNetworkStack.NatType.PORT_RESTRICTED_CONE,
                false);
        var natB = network.nat(InetAddress.ofLiteral("198.51.100.2"), MemoryNetworkStack.NatType.PORT_RESTRICTED_CONE,
                false);
        var stackA = new MemoryNetworkStack(network, List.of(address("10.0.0.1")), natA);
        var stackB = new MemoryNetworkStack(network, List.of(address("10.0.1.1")), natB);
        try (var server = new MemoryTurnServer(serverStack, InetAddress.ofLiteral("198.51.100.50"))) {
            var stun = new IceServer(List.of(URI.create(server.stunUri())), Optional.empty(), Optional.empty());
            try (var a = new Loopback.Peer(PeerConnection.create(Configuration.builder().networkStack(stackA)
                    .tcpCandidates(false).iceServers(List.of(stun)).build()));
                 var b = new Loopback.Peer(PeerConnection.create(Configuration.builder().networkStack(stackB)
                         .tcpCandidates(false).iceServers(List.of(stun)).build()))) {
                var audio = LocalTrack.audio("mic");
                a.pc.addTrack(audio, List.of("s"));
                connect(a, b);
                var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
                try (var _ = PeerConnectionScenariosTest.audioWriter(audio)) {
                    PeerConnectionScenariosTest.assertFrames(remote, 10);
                    var before = srflx(a);
                    // A's NAT drops its mappings: A's datagrams now leave from a new public port, which B's
                    // port-restricted NAT only lets in once B has sent to it
                    natA.rebind();
                    var deadline = System.nanoTime() + Duration.ofSeconds(40).toNanos();
                    while (a.pc.connectionState() == PeerConnectionState.CONNECTED && System.nanoTime() < deadline) {
                        Thread.sleep(100);
                    }
                    a.pc.restartIce();
                    a.pc.setLocalDescription(a.pc.createOffer());
                    assertTrue(a.pc.awaitIceGatheringComplete(Loopback.TIMEOUT));
                    b.pc.setRemoteDescription(a.pc.localDescription().orElseThrow());
                    b.pc.setLocalDescription(b.pc.createAnswer());
                    assertTrue(b.pc.awaitIceGatheringComplete(Loopback.TIMEOUT));
                    a.pc.setRemoteDescription(b.pc.localDescription().orElseThrow());
                    var reconnected = a.pc.awaitConnectionState(PeerConnectionState.CONNECTED, Duration.ofSeconds(30));
                    assertTrue(reconnected, "the restart did not reconnect (" + a.pc.connectionState() + "/"
                            + b.pc.connectionState() + "); server-reflexive candidates before the rebinding " + before
                            + ", in the restart's offer " + srflx(a));
                    PeerConnectionScenariosTest.assertFrames(remote, 50);
                }
            }
        }
    }

    private static NetworkInterfaceAddress address(String ip) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    /// {@return the address and port of every server-reflexive candidate of the peer's local description}
    private static List<String> srflx(Loopback.Peer peer) {
        return peer.pc.localDescription().orElseThrow().sdp().lines()
                .filter(line -> line.startsWith("a=candidate:") && line.contains(" typ srflx "))
                .map(line -> line.split(" ")[4] + ":" + line.split(" ")[5]).toList();
    }
}
