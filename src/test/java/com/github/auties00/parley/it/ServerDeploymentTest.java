package com.github.auties00.parley.it;

import com.github.auties00.parley.datachannel.DataChannelMessage;
import com.github.auties00.parley.ice.IceCandidate;
import com.github.auties00.parley.ice.IceUdpMux;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.PortRange;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.PeerConnectionState;
import com.github.auties00.parley.sdp.SdpAttribute;
import com.github.auties00.parley.sdp.SessionDescription;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static com.github.auties00.parley.it.Loopback.connect;
import static com.github.auties00.parley.it.Loopback.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The server deployment settings of a peer connection's configuration, between connections in one JVM: several
/// connections answering on one shared UDP port, and the port range, announced address and address filter reaching
/// the candidates a connection signals.
@DisplayName("server deployments")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class ServerDeploymentTest {
    /// {@return the candidates of a description's first section}
    private static List<IceCandidate> candidates(String sdp) throws Exception {
        return SessionDescription.parse(sdp).media().getFirst().attributes(SdpAttribute.Candidate.class).stream()
                .map(candidate -> IceCandidate.parse(candidate.value())).toList();
    }

    @Test
    @DisplayName("two connections answer on one UDP mux port and carry their own data channels")
    void sharedUdpPort() throws Exception {
        var stack = NetworkStack.system(Thread.ofVirtual().name("mux-it-", 0).factory());
        try (var mux = IceUdpMux.open(stack, new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 0));
             var serverOne = peer(builder -> builder.udpMuxes(List.of(mux)));
             var serverTwo = peer(builder -> builder.udpMuxes(List.of(mux)));
             var clientOne = peer(); var clientTwo = peer()) {
            var channelOne = clientOne.pc.createDataChannel("one");
            var channelTwo = clientTwo.pc.createDataChannel("two");
            connect(clientOne, serverOne);
            connect(clientTwo, serverTwo);
            for (var server : List.of(serverOne, serverTwo)) {
                var hosts = candidates(server.pc.localDescription().orElseThrow().sdp());
                assertFalse(hosts.isEmpty());
                assertTrue(hosts.stream().allMatch(candidate -> candidate.port()
                        == mux.localAddress().getPort()), hosts.toString());
            }
            assertTrue(channelOne.awaitOpen(Loopback.TIMEOUT));
            assertTrue(channelTwo.awaitOpen(Loopback.TIMEOUT));
            var remoteOne = serverOne.await(PeerConnectionEvent.RemoteDataChannel.class, event -> true).channel();
            var remoteTwo = serverTwo.await(PeerConnectionEvent.RemoteDataChannel.class, event -> true).channel();
            channelOne.send("to one");
            channelTwo.send("to two");
            assertEquals(new DataChannelMessage.Text("to one"), remoteOne.receive(Loopback.TIMEOUT).orElseThrow());
            assertEquals(new DataChannelMessage.Text("to two"), remoteTwo.receive(Loopback.TIMEOUT).orElseThrow());
            remoteTwo.send("back");
            assertEquals(new DataChannelMessage.Text("back"), channelTwo.receive(Loopback.TIMEOUT).orElseThrow());
        }
    }

    @Test
    @DisplayName("a second connection between the same two UDP mux ports fails at once and leaves the first one alone")
    void sharedUdpPortOnBothSides() throws Exception {
        var stack = NetworkStack.system(Thread.ofVirtual().name("mux-it-", 0).factory());
        try (var serverMux = IceUdpMux.open(stack, new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 0));
             var clientMux = IceUdpMux.open(stack, new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 0));
             var serverOne = peer(builder -> builder.udpMuxes(List.of(serverMux)));
             var serverTwo = peer(builder -> builder.udpMuxes(List.of(serverMux)));
             var clientOne = peer(builder -> builder.udpMuxes(List.of(clientMux)));
             var clientTwo = peer(builder -> builder.udpMuxes(List.of(clientMux)))) {
            var channelOne = clientOne.pc.createDataChannel("one");
            clientTwo.pc.createDataChannel("two");
            connect(clientOne, serverOne);
            assertTrue(channelOne.awaitOpen(Loopback.TIMEOUT));
            var remoteOne = serverOne.await(PeerConnectionEvent.RemoteDataChannel.class, event -> true).channel();
            // both muxes already route the other mux's port to the first connection, and DTLS names no connection
            var start = System.nanoTime();
            Loopback.negotiate(clientTwo, serverTwo);
            clientTwo.awaitState(PeerConnectionState.FAILED);
            serverTwo.awaitState(PeerConnectionState.FAILED);
            var elapsed = Duration.ofNanos(System.nanoTime() - start);
            // far below the handshake timeout (30 s) and the ICE failure timer (39.5 s) a silent stall runs into
            assertTrue(elapsed.compareTo(Duration.ofSeconds(10)) < 0, "failed after " + elapsed);
            channelOne.send("to one");
            assertEquals(new DataChannelMessage.Text("to one"), remoteOne.receive(Loopback.TIMEOUT).orElseThrow());
            assertEquals(PeerConnectionState.CONNECTED, clientOne.pc.connectionState());
            assertEquals(PeerConnectionState.CONNECTED, serverOne.pc.connectionState());
        }
    }

    @Test
    @DisplayName("the port range, announced address and address filter of the configuration shape the candidates")
    void gatheringSettings() throws Exception {
        var range = new PortRange(46300, 46339);
        var announced = InetAddress.ofLiteral("203.0.113.9");
        try (var a = peer(builder -> builder.portRange(range)
                .announcedAddresses(Map.of(InetAddress.ofLiteral("0.0.0.0"), announced))
                .maxCandidatePairs(10)
                .networkPollInterval(java.time.Duration.ofSeconds(30)));
             var b = peer(builder -> builder.addressFilter(address -> false))) {
            a.pc.createDataChannel("x");
            a.pc.setLocalDescription(a.pc.createOffer());
            var offered = candidates(a.gatheredDescription().sdp());
            var hosts = offered.stream().filter(candidate -> candidate.type()
                    == com.github.auties00.parley.ice.IceCandidateType.HOST
                    && candidate.tcpType().orElse(null) != com.github.auties00.parley.ice.IceTcpType.ACTIVE)
                    .toList();
            assertFalse(hosts.isEmpty());
            assertTrue(hosts.stream().allMatch(candidate -> range.contains(candidate.port())),
                    hosts.toString());
            assertTrue(offered.stream().anyMatch(candidate -> candidate.address()
                    .equals(announced.getHostAddress())), offered.toString());
            b.pc.setRemoteDescription(a.pc.localDescription().orElseThrow());
            b.pc.setLocalDescription(b.pc.createAnswer());
            assertTrue(candidates(b.gatheredDescription().sdp()).isEmpty(), "the filter left no address");
        }
    }
}
