package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunClass;
import com.github.auties00.parley.stun.StunIntegrity;
import com.github.auties00.parley.stun.StunMessage;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that a check whose response outlasts its retransmission timeout is timed from its first transmission:
/// the response to the first copy, arriving after the retransmission, must not be timed against the retransmission.
@DisplayName("IceAgent round-trip time of retransmitted checks")
@Timeout(60)
class RetransmittedCheckRttTest {
    private static NetworkInterfaceAddress address(String ip) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    @Test
    @DisplayName("never reports a round-trip time shorter than the path's when the check was retransmitted")
    void rttNotUnderestimated() throws Exception {
        var network = new MemoryNetworkStack.Network();
        // 600 ms each way: a 1.2 s round trip, past the 500 ms retransmission timeout of the first check
        network.delay(Duration.ofMillis(600));
        var remote = IceParameters.generate();
        DatagramEndpoint peer = new MemoryNetworkStack(network, List.of(address("10.0.0.2")))
                .bindUdp(new InetSocketAddress(InetAddress.ofLiteral("10.0.0.2"), 9000));
        var reader = Thread.ofVirtual().start(() -> {
            var buffer = ByteBuffer.allocate(2048);
            while (true) {
                try {
                    buffer.clear();
                    var source = peer.receive(buffer);
                    var message = StunMessage.decode(buffer.flip());
                    if (message.messageClass() == StunClass.REQUEST) {
                        peer.send(message.successResponse(List.of(new StunAttribute.XorMappedAddress(source)))
                                .encode(remote.key(), StunIntegrity.HMAC_SHA1, true), source);
                    }
                } catch (Exception exception) {
                    return;
                }
            }
        });
        try (var agent = IceAgent.builder()
                .networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.1"))))
                .tcpCandidates(false).role(IceRole.CONTROLLING).build()) {
            agent.setRemoteParameters(remote);
            agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 2130706431 10.0.0.2 9000 typ host"));
            agent.gather();
            var deadline = System.nanoTime() + Duration.ofSeconds(20).toNanos();
            IceCandidatePairStatistics valid = null;
            while (valid == null && System.nanoTime() < deadline) {
                valid = agent.statistics().pairs().stream()
                        .filter(pair -> pair.state() == IceCandidatePairState.SUCCEEDED).findFirst().orElse(null);
                Thread.sleep(5);
            }
            assertTrue(valid != null, "the pair became valid");
            var measured = valid.currentRoundTripTime();
            assertTrue(measured.isEmpty() || measured.get().compareTo(Duration.ofMillis(1100)) >= 0,
                    "the path's round trip is 1.2 s but the agent reports " + measured.orElseThrow()
                            + " (requests sent: " + valid.requestsSent() + ")");
        } finally {
            peer.close();
            reader.interrupt();
        }
    }
}
