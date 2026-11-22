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
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that the related port [HostCandidatePolicy#MDNS] and [HostCandidatePolicy#NONE] document for
/// server-reflexive candidates is the one the agent signals.
@DisplayName("HostCandidatePolicy related port")
@Timeout(60)
class HiddenHostRelatedPortDocTest {
    private static NetworkInterfaceAddress address(String ip) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    @Test
    @DisplayName("the related port the policies document is the one a hidden host's server-reflexive candidate carries")
    void documentedRelatedPort() throws Exception {
        var source = Files.readString(Path.of("src", "main", "java", "com", "github", "auties00", "parley", "ice",
                "HostCandidatePolicy.java")).lines().map(String::strip)
                .map(line -> line.startsWith("///") ? line.substring(3).strip() : line)
                .collect(java.util.stream.Collectors.joining(" "));
        var marker = "related address `0.0.0.0` (or `::`) port `";
        var documented = new java.util.ArrayList<Integer>();
        for (var index = source.indexOf(marker); index >= 0; index = source.indexOf(marker, index + 1)) {
            var start = index + marker.length();
            documented.add(Integer.parseInt(source.substring(start, source.indexOf('`', start))));
        }
        assertFalse(documented.isEmpty(), "the policies document a related port");
        var network = new MemoryNetworkStack.Network();
        try (var server = new MemoryTurnServer(new MemoryNetworkStack(network, List.of(address("203.0.113.1"))),
                InetAddress.ofLiteral("203.0.113.1"))) {
            var stun = new IceServer(List.of(URI.create(server.stunUri())), Optional.empty(), Optional.empty());
            var stack = new MemoryNetworkStack(network, List.of(address("10.0.0.1")),
                    network.nat(InetAddress.ofLiteral("198.51.100.1"), NatType.FULL_CONE, false));
            try (var agent = IceAgent.builder().networkStack(stack).iceServers(List.of(stun)).tcpCandidates(false)
                    .hostCandidatePolicy(HostCandidatePolicy.NONE).build()) {
                agent.gather();
                assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(10)));
                var reflexive = agent.localCandidates().stream()
                        .filter(candidate -> candidate.type() == IceCandidateType.SERVER_REFLEXIVE).findFirst().orElseThrow();
                var related = reflexive.relatedAddress().orElseThrow();
                assertTrue(related.getAddress().isAnyLocalAddress(), reflexive::toSdp);
                for (var port : documented) {
                    assertEquals(port, related.getPort(), () -> "HostCandidatePolicy documents rport " + port
                            + " but the agent signals " + reflexive.toSdp());
                }
            }
        }
    }
}
