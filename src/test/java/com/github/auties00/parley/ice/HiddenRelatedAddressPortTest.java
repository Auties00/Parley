package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.MemoryNetworkStack.NatType;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.turn.MemoryTurnServer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.net.InetAddress;
import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// An agent behind a NAT on an in-memory network that hides its host addresses and gathers a server-reflexive and a
/// relayed candidate, whose related address then must not reveal the host: RFC 8839 section 5.1 sets it to `0.0.0.0`
/// (or `::`) and the port to `9`, as section 3.1 of the mDNS ICE candidates draft repeats for the server-reflexive
/// candidate of a host hidden behind a `.local` name.
@DisplayName("Related address of the candidates of a hidden host (RFC 8839 section 5.1)")
@Timeout(60)
class HiddenRelatedAddressPortTest {
    private static NetworkInterfaceAddress address(String ip) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    @ParameterizedTest(name = "host policy {0}")
    @EnumSource(value = HostCandidatePolicy.class, names = {"NONE", "MDNS"})
    @DisplayName("signals raddr 0.0.0.0 rport 9 for the server-reflexive and relayed candidates")
    void hiddenRelatedAddress(HostCandidatePolicy policy) throws Exception {
        var network = new MemoryNetworkStack.Network();
        try (var server = new MemoryTurnServer(new MemoryNetworkStack(network, List.of(address("203.0.113.1"))),
                InetAddress.ofLiteral("203.0.113.1"))) {
            var servers = List.of(new IceServer(List.of(URI.create(server.stunUri()), URI.create(server.turnUri())),
                    Optional.of("user"), Optional.of("password")));
            var stack = new MemoryNetworkStack(network, List.of(address("10.0.0.1")),
                    network.nat(InetAddress.ofLiteral("198.51.100.1"), NatType.FULL_CONE, false));
            var link = new com.github.auties00.parley.mdns.MemoryMdnsLink();
            try (var agent = IceAgent.builder().networkStack(stack).iceServers(servers).tcpCandidates(false)
                    .hostCandidatePolicy(policy).mdnsFactory(IceTestPeers.memoryMdns(link, "10.0.0.1")).build()) {
                agent.gather();
                assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(20)));
                var hidden = agent.localCandidates().stream()
                        .filter(candidate -> candidate.type() != IceCandidateType.HOST).toList();
                assertTrue(hidden.stream().anyMatch(candidate -> candidate.type() == IceCandidateType.SERVER_REFLEXIVE),
                        () -> "a server-reflexive candidate was gathered: " + agent.localCandidates());
                assertTrue(hidden.stream().anyMatch(candidate -> candidate.type() == IceCandidateType.RELAY),
                        () -> "a relayed candidate was gathered: " + agent.localCandidates());
                for (var candidate : hidden) {
                    var related = candidate.relatedAddress().orElseThrow();
                    assertTrue(related.getAddress().isAnyLocalAddress(), candidate::toSdp);
                    assertFalse(candidate.toSdp().contains("10.0.0.1"), candidate::toSdp);
                    // "In this case the address MUST be set to "0.0.0.0" (for IPv4 candidates) or "::" (for IPv6
                    // candidates) and the port to "9"."
                    assertEquals(9, related.getPort(), () -> "the hidden related address carries another port than"
                            + " RFC 8839 section 5.1 sets: " + candidate.toSdp());
                }
            }
        }
    }
}
