package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.stun.StunRetransmission;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that a username fragment too long for the `USERNAME` of a connectivity check is refused up front: one
/// reaching the agent made the check throw out of the pacing task, which then never ran again, so the agent stayed
/// `CHECKING` forever instead of turning `FAILED`.
@DisplayName("IceParameters username fragment bound")
@Timeout(60)
class OversizedRemoteUfragStallsAgentTest {
    @Test
    @DisplayName("refuses a username fragment longer than 256 characters")
    void refusesOversized() {
        assertThrows(IllegalArgumentException.class, () -> new IceParameters("a".repeat(70_000), "p".repeat(24), false));
        assertThrows(IllegalArgumentException.class,
                () -> new IceParameters("a".repeat(IceParameters.MAX_UFRAG_LENGTH + 1), "p".repeat(24), false));
    }

    @Test
    @DisplayName("sends checks with the longest fragments and fails once no pair can work")
    void longestFragmentsStillCheckAndFail() throws Exception {
        var defaults = IceTimers.DEFAULT;
        var timers = new IceTimers(defaults.pacing(), new StunRetransmission(Duration.ofMillis(100), 3, 2, false),
                defaults.reliableCheckTimeout(), defaults.nominationDelay(), defaults.consentInterval(),
                defaults.disconnectedAfter(), defaults.consentExpiry(), defaults.gatherTimeout(), defaults.resolveTimeout());
        var network = new MemoryNetworkStack.Network();
        var longest = "a".repeat(IceParameters.MAX_UFRAG_LENGTH);
        try (var agent = IceAgent.builder()
                .networkStack(new MemoryNetworkStack(network, List.of(new NetworkInterfaceAddress("eth0",
                        InetAddress.ofLiteral("10.0.0.1"), 24, false, false, false))))
                .localParameters(new IceParameters(longest, "q".repeat(24), false))
                .timers(timers).tcpCandidates(false).role(IceRole.CONTROLLING).build()) {
            agent.gather();
            assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(10)));
            agent.setRemoteParameters(new IceParameters(longest, "p".repeat(24), false));
            agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 2130706431 10.0.0.2 5000 typ host"));
            agent.endOfRemoteCandidates();
            var deadline = System.nanoTime() + Duration.ofSeconds(15).toNanos();
            while (agent.state() != IceTransportState.FAILED && System.nanoTime() < deadline) {
                Thread.sleep(20);
            }
            assertEquals(IceTransportState.FAILED, agent.state(), "the peer never answers: " + agent.statistics().pairs());
            assertTrue(agent.statistics().pairs().getFirst().requestsSent() > 0, "no check was sent");
        }
    }
}
