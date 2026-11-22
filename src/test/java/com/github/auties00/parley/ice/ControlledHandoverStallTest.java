package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// A network handover of the controlled agent, followed without an ICE restart by polling the network and, in one
/// case, trickling the new host candidate to the controlling agent. The controlling agent must probe its selected pair
/// once a pair from the same local candidate to the peer's new address is valid, whether that address came as a
/// peer-reflexive candidate or as the trickled one, rather than keep sending to the vanished address until the
/// disconnection delay passes.
@DisplayName("a handover of the controlled agent followed without an ICE restart")
@Timeout(60)
class ControlledHandoverStallTest {
    private static NetworkInterfaceAddress address(String ip) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    @ParameterizedTest(name = "candidate trickled: {0}")
    @ValueSource(booleans = {false, true})
    @DisplayName("carries data both ways again within five seconds")
    void handover(boolean trickled) throws Exception {
        var network = new MemoryNetworkStack.Network();
        var mobile = new MemoryNetworkStack(network, List.of(address("10.0.0.2")));
        var fixed = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.1"))))
                .tcpCandidates(false).role(IceRole.CONTROLLING);
        var moving = IceAgent.builder().networkStack(mobile).tcpCandidates(false).role(IceRole.CONTROLLED)
                .networkPollInterval(Duration.ofMillis(100));
        // the moving agent's candidates on its new address reach the fixed one only when trickled
        try (var peers = new IceTestPeers(fixed, moving, _ -> true,
                candidate -> trickled || !candidate.address().equals("10.0.0.3"))) {
            peers.gather();
            peers.awaitConnected(Duration.ofSeconds(20));
            assertTrue(exchange(peers.first, peers.second, Duration.ofSeconds(10)), "no data before the handover");
            mobile.setInterfaces(List.of(address("10.0.0.3")));
            var moved = System.nanoTime();
            var forward = exchange(peers.first, peers.second, Duration.ofSeconds(20));
            var back = exchange(peers.second, peers.first, Duration.ofSeconds(20));
            var took = Duration.ofNanos(System.nanoTime() - moved);
            assertTrue(forward && back && took.compareTo(Duration.ofSeconds(5)) <= 0,
                    "data crossed both ways again only " + took.toMillis() + " ms after the controlled agent moved"
                            + " (forward " + forward + ", back " + back + "); selected "
                            + peers.first.selectedPair() + " / " + peers.second.selectedPair());
        }
    }

    /// {@return whether a datagram `sender` sends reaches `receiver` within `timeout`, sending one every 50 ms}
    private static boolean exchange(IceAgent sender, IceAgent receiver, Duration timeout) throws Exception {
        var inbox = new IceTestPeers.Inbox();
        receiver.setReceiver(inbox);
        var payload = new byte[]{(byte) 0x80, 0x60, 9, 8, 7, 6, 5, 4};
        var deadline = System.nanoTime() + timeout.toNanos();
        while (System.nanoTime() < deadline) {
            try {
                sender.send(ByteBuffer.wrap(payload));
            } catch (java.io.IOException exception) {
                // no pair selected at the moment
            }
            if (inbox.next(Duration.ofMillis(50)) != null) {
                return true;
            }
        }
        return false;
    }
}
