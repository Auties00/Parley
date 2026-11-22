package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.stun.StunRetransmission;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.InetAddress;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// A full checklist keeps the pairs it refuses in a deferred list and forms them once a failed pair makes room. When
/// the remote candidate of a deferred pair is a peer-reflexive one that the peer's signalled candidate then replaces
/// at the same address, the deferred pair still names the replaced candidate, so the promotion drops it as "gone" and
/// the pair of that local candidate and the signalled one is never formed: the only path that works is never checked.
@DisplayName("ICE deferred pairs across a peer-reflexive replacement")
class DeferredPairLostOnPrflxReplacementTest {
    private static NetworkInterfaceAddress address(String name, String ip) {
        return new NetworkInterfaceAddress(name, InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    @ParameterizedTest(name = "peer signals its candidate after the check: {0}")
    @ValueSource(booleans = {false, true})
    @DisplayName("forms the deferred pair once the failed pair makes room, and connects through it")
    void deferredPairIsFormed(boolean signalAfterCheck) throws Exception {
        var network = new MemoryNetworkStack.Network();
        // A has two addresses; nothing sent from 10.0.0.1 arrives, so only 10.0.0.2 can reach B
        network.drop(sent -> sent.from().getAddress().equals(InetAddress.ofLiteral("10.0.0.1")));
        var aStack = new MemoryNetworkStack(network, List.of(address("eth1", "10.0.0.1"), address("eth2", "10.0.0.2")));
        var bStack = new MemoryNetworkStack(network, List.of(address("eth0", "10.0.0.9")));
        var timers = new IceTimers(Duration.ofMillis(50), new StunRetransmission(
                Duration.ofMillis(100), 3, 2, false), Duration.ofSeconds(2), Duration.ofMillis(500),
                Duration.ofSeconds(5), Duration.ofSeconds(10), Duration.ofSeconds(30), Duration.ofSeconds(5),
                Duration.ofSeconds(5));
        // B's checks reach A but its answers never come back, so B's only pair fails after its transaction timeout,
        // which is also its PAC timer: a longer last wait keeps B from failing, and from then on answering no check,
        // before A's deferred pair is formed and checked
        var bTimers = new IceTimers(Duration.ofMillis(50), new StunRetransmission(
                Duration.ofMillis(100), 3, 30, false), Duration.ofSeconds(2), Duration.ofMillis(500),
                Duration.ofSeconds(5), Duration.ofSeconds(10), Duration.ofSeconds(30), Duration.ofSeconds(5),
                Duration.ofSeconds(5));
        var toA = new AtomicBoolean(false);
        var a = IceAgent.builder().networkStack(aStack).tcpCandidates(false).role(IceRole.CONTROLLING)
                .maxCandidatePairs(1).timers(timers);
        var b = IceAgent.builder().networkStack(bStack).tcpCandidates(false).role(IceRole.CONTROLLED).timers(bTimers);
        // B learns only A's first address, so its checks reach A on 10.0.0.1 alone
        try (var peers = new IceTestPeers(a, b, candidate -> candidate.address().equals("10.0.0.1"), _ -> toA.get())) {
            peers.gather();
            var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
            while (peers.first.remoteCandidates().isEmpty() && System.nanoTime() < deadline) {
                Thread.sleep(5);
            }
            assertTrue(!peers.first.remoteCandidates().isEmpty(), "A learned no peer-reflexive candidate");
            if (signalAfterCheck) {
                // B's candidate, at the address A learned as peer-reflexive, replaces it
                peers.second.localCandidates().forEach(peers.first::addRemoteCandidate);
            }
            assertTrue(peers.first.awaitConnected(Duration.ofSeconds(15)),
                    "A never checked from 10.0.0.2: " + peers.first.statistics());
        }
    }
}
