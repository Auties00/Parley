package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.stun.StunRetransmission;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.InetAddress;
import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that an agent turns `FAILED` once the patiently-awaiting-connectivity timer ran out whatever the origin of
/// its [MonotonicClock]: the clock's contract makes readings meaningful only as differences, like
/// [System#nanoTime()], whose readings may be negative, and the builder takes any such clock.
@DisplayName("IceAgent failure under a clock with negative readings")
@Timeout(60)
class PacTimerNegativeClockTest {
    // the offsets of a clock that runs at the rate of System.nanoTime(): none, and one that makes every reading negative
    @ParameterizedTest(name = "clock offset {0}")
    @ValueSource(longs = {0L, Long.MIN_VALUE / 2})
    @DisplayName("fails once the timer ran out when no pair can work")
    void failsAfterTimer(long offset) throws Exception {
        MonotonicClock clock = () -> System.nanoTime() + offset;
        var defaults = IceTimers.DEFAULT;
        // checks that give up after about half a second, so the patiently-awaiting-connectivity timer is that long
        var timers = new IceTimers(defaults.pacing(), new StunRetransmission(Duration.ofMillis(100), 3, 2, false),
                defaults.reliableCheckTimeout(), defaults.nominationDelay(), defaults.consentInterval(),
                defaults.disconnectedAfter(), defaults.consentExpiry(), defaults.gatherTimeout(), defaults.resolveTimeout());
        var network = new MemoryNetworkStack.Network();
        try (var agent = IceAgent.builder()
                .networkStack(new MemoryNetworkStack(network, List.of(new NetworkInterfaceAddress("eth0",
                        InetAddress.ofLiteral("10.0.0.1"), 24, false, false, false))))
                .clock(clock).timers(timers).tcpCandidates(false).role(IceRole.CONTROLLING).build()) {
            agent.gather();
            assertTrue(agent.awaitGatheringComplete(Duration.ofSeconds(10)));
            agent.setRemoteParameters(IceParameters.generate());
            // nothing answers at this address, so its pair fails after the checks give up
            agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 2130706431 10.0.0.2 40000 typ host"));
            agent.endOfRemoteCandidates();
            var deadline = System.nanoTime() + Duration.ofSeconds(15).toNanos();
            while (agent.state() != IceTransportState.FAILED && System.nanoTime() < deadline) {
                Thread.sleep(20);
            }
            assertEquals(IceTransportState.FAILED, agent.state(),
                    "every pair failed, the peer signalled the end of its candidates and the half-second timer ran "
                            + "out 15 s ago of the clock");
        }
    }
}
