package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that the transport counters of [IceTransportStatistics] only grow for the life of the agent, as the
/// webrtc-stats `transport` dictionary requires, when the pairs that carried the traffic leave the checklist: at an
/// ICE restart, which drops the old generation and later its retained pair, and at a handover, which removes the
/// pairs of the interface that went away.
@DisplayName("IceAgent transport counters")
@Timeout(60)
class IceTransportCountersTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static final int BURST = 20;

    private record Totals(long packetsSent, long packetsReceived, long bytesSent, long bytesReceived) {
        static Totals of(IceAgent agent) {
            var statistics = agent.statistics();
            return new Totals(statistics.packetsSent(), statistics.packetsReceived(), statistics.bytesSent(),
                    statistics.bytesReceived());
        }

        void assertNotBelow(Totals earlier, String when) {
            assertTrue(packetsSent >= earlier.packetsSent, when + ": packetsSent went from " + earlier + " to " + this);
            assertTrue(packetsReceived >= earlier.packetsReceived, when + ": packetsReceived went from " + earlier + " to " + this);
            assertTrue(bytesSent >= earlier.bytesSent, when + ": bytesSent went from " + earlier + " to " + this);
            assertTrue(bytesReceived >= earlier.bytesReceived, when + ": bytesReceived went from " + earlier + " to " + this);
        }
    }

    private static NetworkInterfaceAddress address(String ip) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    private static void await(BooleanSupplier condition, String what) throws InterruptedException {
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("timed out waiting for " + what);
            }
            Thread.sleep(10);
        }
    }

    private static boolean selectedFrom(IceAgent agent, String ip) {
        return agent.selectedPair().map(pair -> pair.local().address().equals(ip)).orElse(false);
    }

    // sends a burst each way and waits until both bursts arrived, so the counters of the current pairs hold it
    private static void traffic(IceAgent first, IceAgent second) throws Exception {
        var firstInbox = new IceTestPeers.Inbox();
        var secondInbox = new IceTestPeers.Inbox();
        first.setReceiver(firstInbox);
        second.setReceiver(secondInbox);
        var payload = new byte[]{(byte) 0x80, 0x60, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0};
        for (var index = 0; index < BURST; index++) {
            first.send(ByteBuffer.wrap(payload));
            second.send(ByteBuffer.wrap(payload));
        }
        for (var index = 0; index < BURST; index++) {
            if (firstInbox.next(TIMEOUT) == null || secondInbox.next(TIMEOUT) == null) {
                throw new AssertionError("a burst did not cross the selected pair");
            }
        }
    }

    @Test
    @DisplayName("keep counting the old generation's traffic after an ICE restart selects a new pair")
    void restart() throws Exception {
        var network = new MemoryNetworkStack.Network();
        var first = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.1"))))
                .tcpCandidates(false).role(IceRole.CONTROLLING);
        var second = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.2"))))
                .tcpCandidates(false).role(IceRole.CONTROLLED);
        try (var peers = new IceTestPeers(first, second, _ -> true, _ -> true)) {
            peers.gather();
            peers.awaitConnected(TIMEOUT);
            traffic(peers.first, peers.second);
            var firstBefore = Totals.of(peers.first);
            var secondBefore = Totals.of(peers.second);
            assertTrue(firstBefore.packetsSent >= BURST && firstBefore.packetsReceived >= BURST, firstBefore.toString());
            var changesBefore = peers.first.statistics().selectedCandidatePairChanges();
            var firstNew = IceParameters.generate();
            var secondNew = IceParameters.generate();
            peers.first.restart(firstNew);
            peers.second.restart(secondNew);
            Totals.of(peers.first).assertNotBelow(firstBefore, "after the restart");
            Totals.of(peers.second).assertNotBelow(secondBefore, "after the peer's restart");
            peers.first.setRemoteParameters(secondNew);
            peers.second.setRemoteParameters(firstNew);
            await(() -> peers.first.gatheringState() == IceGatheringState.COMPLETE
                    && peers.second.gatheringState() == IceGatheringState.COMPLETE, "the restart's gathering");
            peers.first.localCandidates().forEach(peers.second::addRemoteCandidate);
            peers.second.localCandidates().forEach(peers.first::addRemoteCandidate);
            peers.first.endOfRemoteCandidates();
            peers.second.endOfRemoteCandidates();
            await(() -> peers.first.statistics().selectedCandidatePairChanges() > changesBefore
                    && peers.second.selectedPair().isPresent(), "a pair of the new generation");
            Totals.of(peers.first).assertNotBelow(firstBefore, "once the new generation selected a pair");
            Totals.of(peers.second).assertNotBelow(secondBefore, "once the peer's new generation selected a pair");
            traffic(peers.first, peers.second);
            var firstAfter = Totals.of(peers.first);
            assertTrue(firstAfter.packetsSent >= firstBefore.packetsSent + BURST
                    && firstAfter.packetsReceived >= firstBefore.packetsReceived + BURST, firstAfter.toString());
            Totals.of(peers.second).assertNotBelow(secondBefore, "after traffic on the new generation");
        }
    }

    @Test
    @DisplayName("keep counting the traffic of the pairs a handover removes")
    void handover() throws Exception {
        var network = new MemoryNetworkStack.Network();
        var mobile = new MemoryNetworkStack(network, List.of(address("10.0.0.1")));
        var first = IceAgent.builder().networkStack(mobile).tcpCandidates(false).role(IceRole.CONTROLLING)
                .networkPollInterval(Duration.ofMillis(100));
        var second = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.2"))))
                .tcpCandidates(false).role(IceRole.CONTROLLED);
        try (var peers = new IceTestPeers(first, second, _ -> true, _ -> true)) {
            peers.gather();
            peers.awaitConnected(TIMEOUT);
            traffic(peers.first, peers.second);
            var before = Totals.of(peers.first);
            mobile.setInterfaces(List.of(address("10.0.0.3")));
            await(() -> peers.first.statistics().pairs().stream()
                    .noneMatch(pair -> pair.pair().local().address().equals("10.0.0.1")), "the old pairs to go");
            Totals.of(peers.first).assertNotBelow(before, "after the old interface's pairs were removed");
            await(() -> selectedFrom(peers.first, "10.0.0.3"), "a pair from the new interface");
            await(() -> peers.second.selectedPair().map(pair -> pair.remote().address().equals("10.0.0.3")).orElse(false),
                    "the peer to select it too");
            traffic(peers.first, peers.second);
            Totals.of(peers.first).assertNotBelow(before, "after traffic on the new interface");
        }
    }
}
