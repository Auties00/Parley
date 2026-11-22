package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.turn.MemoryTurnServer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.time.Duration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// [IceAgent#setTrafficClass(int)] promises to mark "every UDP socket it has and will open" and to report whether
/// every socket accepted the value. It marks only the host sockets: the UDP socket of a TURN client, which carries
/// every datagram of a relayed pair, is never marked, and the call still returns `true`.
@DisplayName("IceAgent DSCP marking of relay sockets")
@Timeout(60)
class RelaySocketNotMarkedByTrafficClassTest {
    private static NetworkInterfaceAddress address(String ip) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    @Test
    @DisplayName("marks the UDP socket that carries a relayed candidate's datagrams to the TURN server")
    void relaySocketMarked() throws Exception {
        var network = new MemoryNetworkStack.Network();
        var serverAddress = InetAddress.ofLiteral("203.0.113.1");
        try (var server = new MemoryTurnServer(new MemoryNetworkStack(network, List.of(address("203.0.113.1"))),
                serverAddress)) {
            var turn = new IceServer(List.of(URI.create(server.turnUri())), Optional.of("user"), Optional.of("password"));
            try (var agent = IceAgent.builder()
                    .networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.1"))))
                    .iceServers(List.of(turn)).transportPolicy(IceTransportPolicy.RELAY).tcpCandidates(false)
                    .role(IceRole.CONTROLLING).build()) {
                agent.gather();
                assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(10)));
                assertTrue(agent.localCandidates().stream().anyMatch(candidate -> candidate.type() == IceCandidateType.RELAY),
                        "a relayed candidate was gathered");
                assertTrue(agent.setTrafficClass(46), "every socket accepted the value");
                var toServer = new LinkedHashSet<InetSocketAddress>();
                for (var sent : network.sent()) {
                    if (sent.to().getAddress().equals(serverAddress)) {
                        toServer.add(sent.from());
                    }
                }
                assertFalse(toServer.isEmpty(), "the agent talked to the TURN server");
                var marks = network.trafficClasses();
                for (var socket : toServer) {
                    assertEquals(46, marks.get(socket), "the socket " + socket + " that carries the relayed candidate's"
                            + " datagrams to the TURN server is not marked; marked: " + marks);
                }
            }
        }
    }
}
