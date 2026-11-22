package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunFormatException;
import com.github.auties00.parley.stun.StunMessage;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A controlling agent with two interfaces and a controlled agent with one, on an in-memory network under simulated
/// time. The first interface dies the moment the controlling agent sends its nominating check on the pair of that
/// interface: the check is never answered and consent on the pair expires, while the pair of the second interface
/// keeps answering.
@DisplayName("Nomination after the pair being nominated lost consent")
@Timeout(120)
class NominationStuckAfterNominatingPairExpiresTest {
    private static NetworkInterfaceAddress address(String name, String ip) {
        return new NetworkInterfaceAddress(name, InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    private static boolean nominating(byte[] datagram) {
        try {
            var buffer = ByteBuffer.wrap(datagram);
            return StunMessage.isStun(buffer) && StunMessage.decode(buffer).has(StunAttribute.UseCandidate.class);
        } catch (StunFormatException exception) {
            return false;
        }
    }

    @Test
    @DisplayName("the controlling agent nominates the pair it fell back to, so the controlled agent selects a pair too")
    void fallbackPairIsNominated() throws Exception {
        var time = new ManualTime();
        var network = new MemoryNetworkStack.Network();
        var dead = new AtomicBoolean();
        network.drop(sent -> {
            var fromFirst = sent.from().getAddress().getHostAddress().equals("10.0.0.1");
            var toFirst = sent.to().getAddress().getHostAddress().equals("10.0.0.1");
            if (fromFirst && nominating(sent.bytes())) {
                // the interface goes down as the nominating check leaves it
                dead.set(true);
            }
            return dead.get() && (fromFirst || toFirst);
        });
        var controlling = IceAgent.builder()
                .networkStack(new MemoryNetworkStack(network, List.of(address("eth0", "10.0.0.1"), address("eth1", "10.0.1.1"))))
                .clock(time).scheduler(time.scheduler()).tcpCandidates(false).role(IceRole.CONTROLLING);
        var controlled = IceAgent.builder()
                .networkStack(new MemoryNetworkStack(network, List.of(address("eth0", "10.0.0.2"))))
                .clock(time).scheduler(time.scheduler()).tcpCandidates(false).role(IceRole.CONTROLLED);
        try (var peers = new IceTestPeers(controlling, controlled, _ -> true, _ -> true)) {
            peers.gather();
            // the pair of the first interface succeeds, is selected and its nomination starts and is lost; the pair
            // of the second interface succeeds and stays valid
            for (var step = 0; step < 300 && !dead.get(); step++) {
                time.advanceSlowly(Duration.ofMillis(20), Duration.ofMillis(20));
            }
            assertTrue(dead.get(), "the controlling agent sent a nominating check from its first interface");
            time.advanceSlowly(Duration.ofSeconds(2), Duration.ofMillis(20));
            assertEquals("10.0.0.1", peers.first.selectedPair().orElseThrow().local().address(),
                    "the controlling agent sends on the pair it is nominating");

            // consent on that pair expires (after the 10 s disconnection delay, as the other pair still answers), well
            // before the 39.5 s the lost nominating check would have taken to time out; then another minute passes
            time.advanceSlowly(Duration.ofSeconds(90), Duration.ofMillis(100));

            var selected = peers.first.selectedPair().orElseThrow();
            assertEquals("10.0.1.1", selected.local().address(), "the controlling agent fell back to the pair that answers");
            var statistics = peers.first.statistics();
            assertTrue(statistics.pairs().stream().anyMatch(pair -> pair.selected() && pair.nominated()),
                    "90 s after the pair being nominated died, the controlling agent has not nominated the pair it fell"
                            + " back to: " + statistics.pairs().stream().map(pair -> pair.pair() + " " + pair.state()
                            + (pair.nominated() ? " nominated" : "") + (pair.selected() ? " selected" : "")).toList());
            assertTrue(peers.second.selectedPair().isPresent(), "the controlled agent selected the nominated pair; its state is "
                    + peers.second.state());
        }
    }
}
