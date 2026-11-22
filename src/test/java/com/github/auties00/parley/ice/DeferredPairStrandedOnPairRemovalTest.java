package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// The pairs a full checklist refuses wait in a deferred list, promoted only when a pair fails. A pair removed
/// because its local candidate went away (an interface vanished, a socket was lost) also makes room, but nothing
/// promotes the deferred pairs then: the agent stops checking, never connects through the pair left waiting, and
/// never fails either, since the deferred pairs count as alive.
@DisplayName("ICE deferred pairs after a local candidate is removed")
class DeferredPairStrandedOnPairRemovalTest {
    private static NetworkInterfaceAddress address(String name, String ip) {
        return new NetworkInterfaceAddress(name, InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    @Test
    @DisplayName("forms the deferred pair once the pair ahead of it is removed with its interface")
    void deferredPairIsFormedAfterRemoval() throws Exception {
        var network = new MemoryNetworkStack.Network();
        // nothing sent from 10.0.0.1 arrives, so its pair's check stays in flight until the interface goes away
        network.drop(sent -> sent.from().getAddress().equals(InetAddress.ofLiteral("10.0.0.1")));
        var aStack = new MemoryNetworkStack(network, List.of(address("eth1", "10.0.0.1"), address("eth2", "10.0.0.2")));
        var bStack = new MemoryNetworkStack(network, List.of(address("eth0", "10.0.0.9")));
        var a = IceAgent.builder().networkStack(aStack).tcpCandidates(false).role(IceRole.CONTROLLING)
                .maxCandidatePairs(1).networkPollInterval(Duration.ofMillis(100));
        var b = IceAgent.builder().networkStack(bStack).tcpCandidates(false).role(IceRole.CONTROLLED);
        // B only learns A's first address, so the second is reached only by A's own checks
        try (var peers = new IceTestPeers(a, b, candidate -> candidate.address().equals("10.0.0.1"), _ -> true)) {
            peers.gather();
            var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
            while (peers.first.statistics().pairs().isEmpty() && System.nanoTime() < deadline) {
                Thread.sleep(5);
            }
            Thread.sleep(300);
            assertTrue(peers.first.statistics().pairs().size() == 1, "checklist: " + peers.first.statistics());
            // the first interface goes away; the pair of the second address waits in the deferred list
            aStack.setInterfaces(List.of(address("eth2", "10.0.0.2")));
            assertTrue(peers.first.awaitConnected(Duration.ofSeconds(15)),
                    "A stopped checking after its pair was removed, state " + peers.first.state() + ": "
                            + peers.first.statistics());
        }
    }
}
