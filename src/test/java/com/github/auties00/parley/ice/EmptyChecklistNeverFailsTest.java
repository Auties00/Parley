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
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that an agent turns `FAILED` when the peer's candidates leave its checklist empty (on a Fetch bad port,
/// refused by the remote address filter, or a `.local` name that never resolves): once gathering is complete and the
/// patiently-awaiting-connectivity timer has run out, no pair can ever work, as the `Failure` section of [IceAgent]
/// states.
@DisplayName("IceAgent with an empty checklist")
@Timeout(60)
class EmptyChecklistNeverFailsTest {
    @Test
    @DisplayName("fails once the timer ran out when the peer's candidates left the checklist empty")
    void emptyChecklistFails() throws Exception {
        var defaults = IceTimers.DEFAULT;
        // checks that give up after about half a second, so the patiently-awaiting-connectivity timer is that long
        var timers = new IceTimers(defaults.pacing(), new StunRetransmission(Duration.ofMillis(100), 3, 2, false),
                defaults.reliableCheckTimeout(), defaults.nominationDelay(), defaults.consentInterval(),
                defaults.disconnectedAfter(), defaults.consentExpiry(), defaults.gatherTimeout(), defaults.resolveTimeout());
        var network = new MemoryNetworkStack.Network();
        try (var agent = IceAgent.builder()
                .networkStack(new MemoryNetworkStack(network, List.of(new NetworkInterfaceAddress("eth0",
                        InetAddress.ofLiteral("10.0.0.1"), 24, false, false, false))))
                .timers(timers).tcpCandidates(false).role(IceRole.CONTROLLING).build()) {
            agent.gather();
            assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(10)));
            agent.setRemoteParameters(IceParameters.generate());
            // the peer's only candidate is on SMTP's port, which the agent never checks
            agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 2130706431 10.0.0.2 25 typ host"));
            agent.endOfRemoteCandidates();
            assertEquals(1, agent.statistics().remoteCandidatesDropped());
            var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
            while (agent.state() != IceTransportState.FAILED && System.nanoTime() < deadline) {
                Thread.sleep(20);
            }
            assertEquals(IceTransportState.FAILED, agent.state(),
                    "no pair can ever work, the peer signalled the end of its candidates and the timer ran out");
        }
    }
}
