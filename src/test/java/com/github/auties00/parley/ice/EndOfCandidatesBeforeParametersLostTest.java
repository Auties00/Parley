package com.github.auties00.parley.ice;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;

import static com.github.auties00.parley.ice.IceTestPeers.loopbackBuilder;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that an end-of-candidates indication given before the peer's ICE parameters is kept, like the remote
/// candidates given before them: [IceAgent#addRemoteCandidate(IceCandidate)] takes candidates at any time and keeps
/// those added before [IceAgent#setRemoteParameters(IceParameters)], so an agent that has every candidate and the
/// end of them before the first parameters turns `COMPLETED`.
@DisplayName("IceAgent end of candidates before the remote parameters")
@Timeout(60)
class EndOfCandidatesBeforeParametersLostTest {
    @Test
    @DisplayName("completes when the peer's candidates and end of candidates arrive before its parameters")
    void completes() throws Exception {
        try (var first = loopbackBuilder().role(IceRole.CONTROLLING).tcpCandidates(false).build();
             var second = loopbackBuilder().role(IceRole.CONTROLLED).tcpCandidates(false).build()) {
            first.gather();
            second.gather();
            assertTrue(first.awaitGatheringComplete(Duration.ofSeconds(10)));
            assertTrue(second.awaitGatheringComplete(Duration.ofSeconds(10)));
            // the first agent learns everything in the usual order
            first.setRemoteParameters(second.localParameters());
            second.localCandidates().forEach(first::addRemoteCandidate);
            first.endOfRemoteCandidates();
            // the second agent gets the first's candidates and their end before its parameters
            first.localCandidates().forEach(second::addRemoteCandidate);
            second.endOfRemoteCandidates();
            second.setRemoteParameters(first.localParameters());
            assertTrue(first.awaitConnected(Duration.ofSeconds(15)));
            assertTrue(second.awaitConnected(Duration.ofSeconds(15)));
            var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
            while ((first.state() != IceTransportState.COMPLETED || second.state() != IceTransportState.COMPLETED)
                    && System.nanoTime() < deadline) {
                Thread.sleep(20);
            }
            assertEquals(IceTransportState.COMPLETED, first.state());
            assertEquals(IceTransportState.COMPLETED, second.state(),
                    "the second agent has every candidate of its peer and their end");
        }
    }
}
