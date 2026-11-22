package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.stun.StunIntegrity;
import com.github.auties00.parley.stun.StunMessage;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The failure rules of RFC 8863 and the W3C `failed` state: no failure before the patiently-awaiting-connectivity
/// timer runs out, the timer standing in for an end-of-candidates indication, and `FAILED` terminal until new
/// remote parameters arrive. Each agent runs on a manual clock against a peer that answers every check with
/// `487 Role Conflict`, so its only pair fails within a few hundred simulated milliseconds.
@DisplayName("IceAgent patiently awaiting connectivity")
@Timeout(60)
class IcePacTest {
    /// The RFC 8863 timer with the default timers, the transaction timeout of one check.
    private static final Duration PAC = Duration.ofMillis(39_500);

    private static NetworkInterfaceAddress address(String ip) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    private static void await(BooleanSupplier condition, String what) throws InterruptedException {
        var deadline = System.nanoTime() + Duration.ofSeconds(15).toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("timed out waiting for " + what);
            }
            Thread.sleep(10);
        }
    }

    /// An agent at `10.0.0.1` whose remote candidate at `10.0.0.2:9000` answers every check with a role conflict.
    private static final class Harness implements AutoCloseable {
        final ManualTime time = new ManualTime();
        final MemoryNetworkStack.Network network = new MemoryNetworkStack.Network();
        final CopyOnWriteArrayList<IceEvent> events = new CopyOnWriteArrayList<>();
        final IceParameters remote = IceParameters.generate();
        final IceAgent agent;
        final com.github.auties00.parley.net.DatagramEndpoint peer;

        Harness() throws Exception {
            var peerStack = new MemoryNetworkStack(network, List.of(address("10.0.0.2")));
            agent = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.1"))))
                    .clock(time).scheduler(time.scheduler()).tcpCandidates(false).eventListener(events::add).build();
            peer = peerStack.bindUdp(new InetSocketAddress(InetAddress.ofLiteral("10.0.0.2"), 9000));
            Thread.ofVirtual().start(() -> {
                var buffer = ByteBuffer.allocate(1500);
                try {
                    while (true) {
                        buffer.clear();
                        var source = peer.receive(buffer);
                        var request = StunMessage.decode(buffer.flip());
                        var conflict = request.errorResponse(487, "Role Conflict", List.of());
                        peer.send(conflict.encode(remote.key(), StunIntegrity.HMAC_SHA1, true), source);
                    }
                } catch (Exception _) {
                    // Closed.
                }
            });
            agent.gather();
            await(() -> events.contains(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE)), "gathering");
            agent.setRemoteParameters(remote);
            agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 2130706431 10.0.0.2 9000 typ host"));
        }

        /// Advances the clock by `duration` in small steps.
        void advance(Duration duration) throws InterruptedException {
            time.advanceSlowly(duration, Duration.ofMillis(50));
        }

        @Override
        public void close() throws IOException {
            agent.close();
            peer.close();
        }
    }

    @Test
    @DisplayName("holds FAILED back until the PAC timer runs out, though every pair failed after the end of candidates")
    void failureWaitsForPac() throws Exception {
        try (var harness = new Harness()) {
            harness.agent.endOfRemoteCandidates();
            harness.advance(Duration.ofSeconds(10));
            assertTrue(!harness.agent.statistics().pairs().isEmpty() && harness.agent.statistics().pairs().stream().allMatch(pair -> pair.state() == IceCandidatePairState.FAILED),
                    harness.agent.statistics()::toString);
            assertEquals(IceTransportState.CHECKING, harness.agent.state(), "no failure before the PAC timer runs out");
            harness.advance(PAC);
            assertEquals(IceTransportState.FAILED, harness.agent.state());
        }
    }

    @Test
    @DisplayName("fails once the PAC timer runs out even when the peer never signals the end of its candidates")
    void pacStandsInForEndOfCandidates() throws Exception {
        try (var harness = new Harness()) {
            harness.advance(PAC.plusSeconds(2));
            assertEquals(IceTransportState.FAILED, harness.agent.state());
        }
    }

    @Test
    @DisplayName("stays FAILED when a late candidate arrives, and leaves it only for new remote parameters")
    void failedIsTerminal() throws Exception {
        try (var harness = new Harness()) {
            harness.advance(PAC.plusSeconds(2));
            assertEquals(IceTransportState.FAILED, harness.agent.state());
            harness.agent.addRemoteCandidate(IceCandidate.parse("candidate:2 1 udp 2130706431 10.0.0.2 9001 typ host"));
            harness.advance(Duration.ofSeconds(1));
            assertEquals(IceTransportState.FAILED, harness.agent.state(), "a late candidate does not undo the failure");
            harness.agent.setRemoteParameters(IceParameters.generate());
            assertTrue(harness.agent.state() == IceTransportState.NEW || harness.agent.state() == IceTransportState.CHECKING,
                    "an ICE restart leaves FAILED: " + harness.agent.state());
            harness.agent.addRemoteCandidate(IceCandidate.parse("candidate:3 1 udp 2130706431 10.0.0.2 9000 typ host"));
            harness.advance(Duration.ofSeconds(5));
            assertEquals(IceTransportState.CHECKING, harness.agent.state(), "the new generation's PAC timer runs");
        }
    }
}
