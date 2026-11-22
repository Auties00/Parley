package com.github.auties00.parley.ice;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.List;

import static com.github.auties00.parley.ice.IceTestPeers.loopbackBuilder;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/// Checks that a candidate pool held back until [IceAgent#gather()] stays out of the statistics' local candidates,
/// documented as "the local candidates, as signalled", as it stays out of [IceAgent#localCandidates()].
@DisplayName("IceAgent statistics while pooling candidates")
@Timeout(60)
class PooledCandidatesInStatisticsTest {
    @Test
    @DisplayName("lists no local candidate in the statistics before gather() reports the pool")
    void pooled() throws Exception {
        try (var agent = loopbackBuilder().tcpCandidates(false).candidatePoolSize(1).build()) {
            var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
            while (agent.statistics().localCandidates().isEmpty() && System.nanoTime() < deadline) {
                Thread.sleep(20);
            }
            assertEquals(List.of(), agent.localCandidates(), "nothing is signalled before gather()");
            assertEquals(agent.localCandidates(), agent.statistics().localCandidates(),
                    "the statistics list candidates nobody signalled yet");
            agent.gather();
            assertFalse(agent.localCandidates().isEmpty());
        }
    }
}
