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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// An agent behind a symmetric NAT on an in-memory network that asks two STUN servers: the NAT maps its socket to
/// another port toward each server, so the agent gathers two server-reflexive candidates on one base.
@DisplayName("Priorities of the candidates of one gathering (RFC 8445 section 5.1.2)")
@Timeout(60)
class DuplicateCandidatePriorityTest {
    private static NetworkInterfaceAddress address(String ip) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    @Test
    @DisplayName("gives each candidate a priority of its own")
    void prioritiesAreUnique() throws Exception {
        var network = new MemoryNetworkStack.Network();
        try (var one = new MemoryTurnServer(new MemoryNetworkStack(network, List.of(address("203.0.113.1"))),
                InetAddress.ofLiteral("203.0.113.1"));
             var two = new MemoryTurnServer(new MemoryNetworkStack(network, List.of(address("203.0.113.2"))),
                     InetAddress.ofLiteral("203.0.113.2"))) {
            var servers = List.of(
                    new IceServer(List.of(URI.create(one.stunUri())), Optional.empty(), Optional.empty()),
                    new IceServer(List.of(URI.create(two.stunUri())), Optional.empty(), Optional.empty()));
            var stack = new MemoryNetworkStack(network, List.of(address("10.0.0.1")),
                    network.nat(InetAddress.ofLiteral("198.51.100.1"), NatType.SYMMETRIC, false));
            try (var agent = IceAgent.builder().networkStack(stack).iceServers(servers).tcpCandidates(false).build()) {
                agent.gather();
                assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(20)));
                var candidates = agent.localCandidates();
                var reflexive = candidates.stream().filter(candidate -> candidate.type() == IceCandidateType.SERVER_REFLEXIVE).toList();
                assertEquals(2, reflexive.size(), () -> "one server-reflexive candidate for each mapping: " + candidates);
                // "Each candidate for a data stream MUST have a unique priority"
                assertEquals(candidates.size(), candidates.stream().map(IceCandidate::priority).distinct().count(),
                        () -> "two candidates share a priority: " + candidates.stream().map(IceCandidate::toSdp).toList());
            }
        }
    }
}
