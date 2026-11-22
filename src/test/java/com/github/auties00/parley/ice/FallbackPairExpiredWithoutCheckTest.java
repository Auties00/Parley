package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A controlling agent with five addresses and a controlled agent with one, on an in-memory network under simulated
/// time. All five pairs are valid; the selected pair and the three standby pairs keep their consent fresh, the fifth
/// is only ever checked once, when the call is set up. A minute into the call the four best addresses stop working at
/// once (one interface that carried them goes down); the fifth address keeps working.
@DisplayName("Fallback to a valid pair that was not a standby pair")
@Timeout(120)
class FallbackPairExpiredWithoutCheckTest {
    private static NetworkInterfaceAddress address(String name, String ip) {
        return new NetworkInterfaceAddress(name, InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    @Test
    @DisplayName("asks the pair before giving it up, and moves the call to it")
    void fallsBackToTheFifthPair() throws Exception {
        var time = new ManualTime();
        var network = new MemoryNetworkStack.Network();
        var down = new AtomicBoolean();
        var dead = List.of("10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4");
        network.drop(sent -> down.get() && (dead.contains(sent.from().getAddress().getHostAddress())
                || dead.contains(sent.to().getAddress().getHostAddress())));
        var interfaces = new ArrayList<NetworkInterfaceAddress>();
        for (var index = 1; index <= 4; index++) {
            interfaces.add(address("wlan0", "10.0.0." + index));
        }
        interfaces.add(address("wwan0", "10.0.1.1"));
        var inbox = new IceTestPeers.Inbox();
        var controlling = IceAgent.builder().networkStack(new MemoryNetworkStack(network, interfaces))
                .clock(time).scheduler(time.scheduler()).tcpCandidates(false).role(IceRole.CONTROLLING);
        var controlled = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("eth0", "10.0.2.1"))))
                .clock(time).scheduler(time.scheduler()).tcpCandidates(false).role(IceRole.CONTROLLED).receiver(inbox);
        try (var peers = new IceTestPeers(controlling, controlled, _ -> true, _ -> true)) {
            peers.gather();
            for (var step = 0; step < 500 && peers.first.state() != IceTransportState.COMPLETED; step++) {
                time.advanceSlowly(Duration.ofMillis(20), Duration.ofMillis(20));
            }
            assertEquals(IceTransportState.COMPLETED, peers.first.state());
            // a minute of call: consent checks run on the selected pair and its three standby pairs
            time.advanceSlowly(Duration.ofSeconds(60), Duration.ofMillis(100));
            var valid = peers.first.statistics().pairs().stream()
                    .filter(pair -> pair.state() == IceCandidatePairState.SUCCEEDED).count();
            assertEquals(5, valid, "all five pairs are valid before the interface goes down");
            assertEquals("10.0.0.1", peers.first.selectedPair().orElseThrow().local().address());

            down.set(true);
            // consent on the four dead pairs runs out after 30 s; the pair of the fifth address still answers
            time.advanceSlowly(Duration.ofSeconds(45), Duration.ofMillis(100));

            var pairs = peers.first.statistics().pairs().stream().map(pair -> pair.pair().local().address() + " "
                    + pair.state() + " requests " + pair.requestsSent() + " responses " + pair.responsesReceived()).toList();
            assertNotEquals(IceTransportState.FAILED, peers.first.state(), "the agent gave up although the pair of 10.0.1.1 still"
                    + " works; it sent that pair no check after the one that validated it: " + pairs);
            assertEquals("10.0.1.1", peers.first.selectedPair().orElseThrow().local().address(), pairs::toString);
            var payload = new byte[]{(byte) 0x80, 1, 2, 3};
            assertDoesNotThrow(() -> peers.first.send(ByteBuffer.wrap(payload)));
            assertArrayEquals(payload, inbox.next(Duration.ofSeconds(5)));
            assertTrue(peers.second.selectedPair().isPresent(), "the controlled agent follows; its state is " + peers.second.state());
        }
    }
}
