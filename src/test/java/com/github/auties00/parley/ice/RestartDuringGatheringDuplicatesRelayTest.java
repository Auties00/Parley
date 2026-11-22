package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.MemoryNetworkStack;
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
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that an ICE restart while the first gathering still waits on its TURN server leaves the new generation one
/// relayed candidate per server, family and transport: the restart's regathering allocated again while the first
/// gathering's Allocate was in flight, and the late answer of that first Allocate was added and signalled too, so the
/// new generation signalled two relayed candidates of one server with the same foundation and the same priority
/// (RFC 8445 section 5.1.2.1: the local preference MUST be unique among candidates of one type and component) and
/// held two allocations on the server.
@DisplayName("IceAgent restart during gathering")
@Timeout(60)
class RestartDuringGatheringDuplicatesRelayTest {
    private static NetworkInterfaceAddress address(String ip) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    @Test
    @DisplayName("signals one relayed candidate of the server, with a unique priority, after a restart during gathering")
    void oneRelay() throws Exception {
        var network = new MemoryNetworkStack.Network();
        var serverStack = new MemoryNetworkStack(network, List.of(address("203.0.113.1")));
        try (var server = new MemoryTurnServer(serverStack, InetAddress.ofLiteral("203.0.113.1"))) {
            var servers = List.of(new IceServer(List.of(URI.create(server.turnUri())),
                    Optional.of("user"), Optional.of("password")));
            var stack = new MemoryNetworkStack(network, List.of(address("10.0.0.1")),
                    network.nat(InetAddress.ofLiteral("198.51.100.1"), MemoryNetworkStack.NatType.FULL_CONE, false));
            // the Allocate of the first gathering is still in flight when the restart regathers
            network.delay(Duration.ofMillis(150));
            var events = new CopyOnWriteArrayList<IceEvent>();
            try (var agent = IceAgent.builder().networkStack(stack).iceServers(servers).tcpCandidates(false)
                    .eventListener(events::add).build()) {
                agent.gather();
                Thread.sleep(50);
                var restarted = IceParameters.generate();
                agent.restart(restarted);
                assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(20)));
                // let a late answer of the first Allocate land
                Thread.sleep(2000);
                var relays = events.stream()
                        .filter(event -> event instanceof IceEvent.CandidateGathered(var candidate, var _)
                                && candidate.type() == IceCandidateType.RELAY
                                && candidate.usernameFragment().equals(Optional.of(restarted.usernameFragment())))
                        .map(event -> ((IceEvent.CandidateGathered) event).candidate())
                        .toList();
                assertEquals(1, relays.size(), "relayed candidates signalled in the new generation: " + relays);
                assertEquals(1, server.allocations(), "allocations the agent holds on the server");
            }
        }
    }
}
