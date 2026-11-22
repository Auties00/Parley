package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A lite agent on an in-memory network under simulated time whose full peer goes away: before it sent a single
/// check, or after a call during which it checked the lite agent from two addresses.
@DisplayName("Failure of a lite agent whose peer went away")
@Timeout(60)
class LiteAgentNeverFailsTest {
    private static NetworkInterfaceAddress address(String name, String ip) {
        return new NetworkInterfaceAddress(name, InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    @Test
    @DisplayName("turns FAILED when the peer never sends a check and the timer of RFC 8863 has run out")
    void peerNeverChecks() throws Exception {
        var time = new ManualTime();
        var network = new MemoryNetworkStack.Network();
        try (var lite = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("eth0", "10.0.0.2"))))
                .clock(time).scheduler(time.scheduler()).tcpCandidates(false).lite(true).build()) {
            lite.gather();
            assertTrue(lite.awaitGatheringComplete(Duration.ofSeconds(5)));
            lite.setRemoteParameters(IceParameters.generate(false));
            lite.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 2130706431 10.0.0.9 5000 typ host"));
            lite.endOfRemoteCandidates();

            // gathering is complete, the peer signalled the end of its candidates, and nothing arrives for four
            // times the 39.5 s of the patiently-awaiting-connectivity timer
            time.advanceSlowly(Duration.ofSeconds(160), Duration.ofMillis(500));

            assertEquals(IceTransportState.FAILED, lite.state(), () -> "the lite agent's peer never showed up; its pairs: "
                    + lite.statistics().pairs().stream().map(pair -> pair.pair() + " " + pair.state()).toList());
        }
    }

    @Test
    @DisplayName("turns FAILED when a peer that checked it from two addresses stops for good")
    void peerLeavesAfterTheCall() throws Exception {
        var time = new ManualTime();
        var network = new MemoryNetworkStack.Network();
        var gone = new AtomicBoolean();
        network.drop(_ -> gone.get());
        var full = IceAgent.builder()
                .networkStack(new MemoryNetworkStack(network, List.of(address("eth0", "10.0.0.1"), address("eth1", "10.0.1.1"))))
                .clock(time).scheduler(time.scheduler()).tcpCandidates(false).role(IceRole.CONTROLLING);
        var lite = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("eth0", "10.0.0.2"))))
                .clock(time).scheduler(time.scheduler()).tcpCandidates(false).lite(true);
        try (var peers = new IceTestPeers(full, lite, _ -> true, _ -> true)) {
            peers.gather();
            for (var step = 0; step < 500 && peers.second.state() != IceTransportState.COMPLETED; step++) {
                time.advanceSlowly(Duration.ofMillis(20), Duration.ofMillis(20));
            }
            assertEquals(IceTransportState.COMPLETED, peers.second.state());
            time.advanceSlowly(Duration.ofSeconds(10), Duration.ofMillis(100));

            // the peer loses its network for good: consent on the lite agent's selected pair runs out after 30 s
            gone.set(true);
            time.advanceSlowly(Duration.ofSeconds(160), Duration.ofMillis(500));

            var states = peers.secondEvents.stream().filter(event -> event instanceof IceEvent.StateChanged).toList();
            assertEquals(IceTransportState.FAILED, peers.second.state(), () -> "160 s after the peer's last check the lite agent"
                    + " has selected " + peers.second.selectedPair() + " and reported " + states + "; its pairs: "
                    + peers.second.statistics().pairs().stream().map(pair -> pair.pair() + " " + pair.state()).toList());
        }
    }
}
