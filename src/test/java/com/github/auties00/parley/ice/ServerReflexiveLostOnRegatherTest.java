package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.MemoryNetworkStack.NatType;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.turn.MemoryTurnServer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// After [IceAgent#setServers(List, IceTransportPolicy, HostCandidatePolicy)] the next ICE restart gathers the
/// server-reflexive candidates again through the same host sockets; the regathered mapping must be signalled, not
/// dropped as redundant with the candidate of the previous gathering.
@DisplayName("IceAgent server-reflexive candidates after setServers and a restart")
@Timeout(60)
class ServerReflexiveLostOnRegatherTest {
    private static NetworkInterfaceAddress address(String ip) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    @Test
    @DisplayName("signals the server-reflexive candidate again after a restart that follows setServers")
    void reflexiveSignalledAgain() throws Exception {
        var network = new MemoryNetworkStack.Network();
        try (var server = new MemoryTurnServer(new MemoryNetworkStack(network, List.of(address("203.0.113.1"))),
                InetAddress.ofLiteral("203.0.113.1"))) {
            var stun = new IceServer(List.of(URI.create(server.stunUri())), Optional.empty(), Optional.empty());
            var stack = new MemoryNetworkStack(network, List.of(address("10.0.0.1")),
                    network.nat(InetAddress.ofLiteral("198.51.100.1"), NatType.PORT_RESTRICTED_CONE, false));
            try (var agent = IceAgent.builder().networkStack(stack).iceServers(List.of(stun)).tcpCandidates(false)
                    .role(IceRole.CONTROLLING).build()) {
                agent.gather();
                assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(10)));
                assertTrue(agent.localCandidates().stream()
                                .anyMatch(candidate -> candidate.type() == IceCandidateType.SERVER_REFLEXIVE),
                        () -> "the first gathering found the server-reflexive candidate: " + agent.localCandidates());
                // the same STUN server, only the host candidate policy changes
                agent.setServers(List.of(stun), IceTransportPolicy.ALL, HostCandidatePolicy.NONE);
                agent.restart(IceParameters.generate());
                assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(10)));
                assertTrue(agent.localCandidates().stream()
                                .anyMatch(candidate -> candidate.type() == IceCandidateType.SERVER_REFLEXIVE),
                        () -> "after the restart the agent signals no server-reflexive candidate: "
                                + agent.localCandidates());
            }
        }
    }
}
