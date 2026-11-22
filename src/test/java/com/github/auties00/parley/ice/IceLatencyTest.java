package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.InetAddress;
import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Connects two agents over an in-memory network whose datagrams take a fixed time to arrive, in real time: round
/// trips at and above `Ta`, which loopback tests never reach.
@DisplayName("IceAgent over a slow path")
@Timeout(60)
class IceLatencyTest {
    private static NetworkInterfaceAddress address(String ip) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    /// {@return whether the agent selected a nominated pair}
    private static boolean nominatedSelection(IceAgent agent) {
        var statistics = agent.statistics();
        return statistics.selectedPair().isPresent() && statistics.pairs().stream()
                .anyMatch(pair -> pair.pair().equals(statistics.selectedPair().get()) && pair.nominated());
    }

    @ParameterizedTest(name = "{0} ms one way")
    @ValueSource(ints = {10, 25, 50, 100})
    @DisplayName("the controlling agent nominates, and both select the nominated pair, at round trips of Ta and more")
    void nominatesAtHighRtt(int oneWayMillis) throws Exception {
        var network = new MemoryNetworkStack.Network();
        network.delay(Duration.ofMillis(oneWayMillis));
        var first = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.1"))))
                .tcpCandidates(false).role(IceRole.CONTROLLING);
        var second = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.2"))))
                .tcpCandidates(false).role(IceRole.CONTROLLED);
        try (var peers = new IceTestPeers(first, second, candidate -> true, candidate -> true)) {
            peers.gather();
            peers.awaitConnected(Duration.ofSeconds(10));
            var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
            while (!(nominatedSelection(peers.first) && nominatedSelection(peers.second))
                    && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            for (var agent : List.of(peers.first, peers.second)) {
                assertTrue(nominatedSelection(agent),
                        () -> agent.role() + " has no nominated selected pair: " + agent.statistics());
            }
        }
    }
}
