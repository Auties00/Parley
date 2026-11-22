package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Two full agents on an in-memory network under simulated time. The first gets the peer's parameters at once (the
/// answer) but the peer's trickled candidates only after its patiently-awaiting-connectivity timer ran out, as over
/// a signalling channel that stalls for 41 seconds; nothing is wrong with the network path. The failure is terminal for
/// the generation, so the agent must not connect on the late candidates while it reports FAILED.
@DisplayName("Late candidates of an agent that turned FAILED")
@Timeout(60)
class SelectedPairWhileFailedTest {
    private static NetworkInterfaceAddress address(String ip) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    @ParameterizedTest(name = "failed agent {0}")
    @EnumSource(IceRole.class)
    @DisplayName("an agent that turned FAILED neither checks nor answers late candidates, so it selects no pair while it reports FAILED")
    void failedAgentSelectsNoPair(IceRole role) throws Exception {
        var time = new ManualTime();
        var network = new MemoryNetworkStack.Network();
        var firstEvents = new CopyOnWriteArrayList<IceEvent>();
        var firstCandidates = new CopyOnWriteArrayList<IceCandidate>();
        var secondCandidates = new CopyOnWriteArrayList<IceCandidate>();
        try (var first = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.1"))))
                .clock(time).scheduler(time.scheduler()).tcpCandidates(false).role(role)
                .eventListener(event -> {
                    firstEvents.add(event);
                    if (event instanceof IceEvent.CandidateGathered(var candidate, var server)) {
                        firstCandidates.add(candidate);
                    }
                }).build();
             var second = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.2"))))
                     .clock(time).scheduler(time.scheduler()).tcpCandidates(false)
                     .role(role == IceRole.CONTROLLING ? IceRole.CONTROLLED : IceRole.CONTROLLING)
                     .eventListener(event -> {
                         if (event instanceof IceEvent.CandidateGathered(var candidate, var server)) {
                             secondCandidates.add(candidate);
                         }
                     }).build()) {
            first.gather();
            second.gather();
            assertTrue(first.awaitGatheringComplete(Duration.ofSeconds(5)));
            assertTrue(second.awaitGatheringComplete(Duration.ofSeconds(5)));

            // the peer's parameters arrive, its candidates do not: after the 39.5 s timer the agent fails
            first.setRemoteParameters(second.localParameters());
            time.advanceSlowly(Duration.ofSeconds(41), Duration.ofMillis(500));
            assertEquals(IceTransportState.FAILED, first.state());

            // the signalling channel delivers the rest
            second.setRemoteParameters(first.localParameters());
            firstCandidates.forEach(second::addRemoteCandidate);
            secondCandidates.forEach(first::addRemoteCandidate);
            first.endOfRemoteCandidates();
            second.endOfRemoteCandidates();
            time.advanceSlowly(Duration.ofSeconds(5), Duration.ofMillis(20));

            // FAILED is terminal for the generation: the late candidates are neither checked nor answered, so the
            // agent selects nothing, carries nothing, and the peer gets no path to it either
            assertEquals(IceTransportState.FAILED, first.state());
            assertTrue(first.selectedPair().isEmpty(), "a failed agent selected " + first.selectedPair());
            assertTrue(firstEvents.stream().noneMatch(event -> event instanceof IceEvent.SelectedPairChanged),
                    "a failed agent reported a selected pair: " + firstEvents);
            assertThrows(IceException.class, () -> first.send(ByteBuffer.wrap(new byte[]{(byte) 0x80, 1, 2, 3})));
            assertTrue(second.selectedPair().isEmpty(), "the peer selected " + second.selectedPair()
                    + " to an agent that failed");
        }
    }
}
