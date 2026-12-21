package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.stun.StunClass;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunMethod;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Two lite agents on an in-memory network under simulated time, which select a pair without checks and then send
/// no application data for two minutes.
@DisplayName("Keepalives of two lite agents (RFC 8445 section 11)")
@Timeout(60)
class LiteToLiteNoKeepaliveTest {
    private static NetworkInterfaceAddress address(String ip) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    @Test
    @DisplayName("each lite agent sends a keepalive on its selected pair while it sends nothing else")
    void idlePairIsKeptAlive() throws Exception {
        var time = new ManualTime();
        var network = new MemoryNetworkStack.Network();
        var first = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.1"))))
                .clock(time).scheduler(time.scheduler()).tcpCandidates(false).lite(true);
        var second = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.2"))))
                .clock(time).scheduler(time.scheduler()).tcpCandidates(false).lite(true);
        try (var peers = new IceTestPeers(first, second, _ -> true, _ -> true)) {
            // the lite agent that made the offer controls
            peers.first.setRole(IceRole.CONTROLLING);
            peers.gather();
            for (var step = 0; step < 100 && (peers.first.selectedPair().isEmpty() || peers.second.selectedPair().isEmpty()); step++) {
                time.advanceSlowly(Duration.ofMillis(100), Duration.ofMillis(50));
            }
            assertTrue(peers.first.selectedPair().isPresent() && peers.second.selectedPair().isPresent(),
                    "both lite agents selected a pair");
            peers.first.send(ByteBuffer.wrap(new byte[]{(byte) 0x80, 1, 2, 3}));
            peers.second.send(ByteBuffer.wrap(new byte[]{(byte) 0x80, 1, 2, 3}));
            var before = network.sent().size();

            // section 11: "An agent MUST send a keepalive on each candidate pair that is used for sending data if no
            // packet has been sent on that pair in the last Tr seconds", Tr being 15 seconds by default; two minutes
            // leave room for a much larger one
            time.advanceSlowly(Duration.ofSeconds(120), Duration.ofMillis(500));

            var idle = network.sent().subList(before, network.sent().size());
            for (var sent : idle) {
                var message = StunMessage.decode(sent.buffer());
                assertTrue(message.messageClass() == StunClass.INDICATION && StunMethod.BINDING.equals(message.method()),
                        "an idle pair of two lite agents carries only Binding indications");
            }
            var fromFirst = idle.stream().filter(sent -> sent.from().getAddress().getHostAddress().equals("10.0.0.1")).count();
            var fromSecond = idle.stream().filter(sent -> sent.from().getAddress().getHostAddress().equals("10.0.0.2")).count();
            // one keepalive at most one consent interval (up to 6 seconds) after each 15 seconds of silence
            assertTrue(fromFirst >= 5 && fromSecond >= 5, "in 120 idle seconds on the selected pair the first lite agent"
                    + " sent " + fromFirst + " keepalives and the second " + fromSecond);
            assertTrue(fromFirst <= 8 && fromSecond <= 8, "in 120 idle seconds the first lite agent sent " + fromFirst
                    + " keepalives and the second " + fromSecond + ", more than one per 15 seconds");
        }
    }
}
