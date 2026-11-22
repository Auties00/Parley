package com.github.auties00.parley.ice;

import com.github.auties00.parley.stun.StunRetransmission;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// The pair retained across an ICE restart keeps carrying data "and consent checks under the old credentials" until
/// a pair of the new generation is selected. A second restart before the first generation connected must keep the
/// retained pair on the credentials of its own generation: the peer still checks it with those, and an agent that
/// re-keys the retained pair to the intermediate generation answers the peer's consent checks with 401, so the
/// peer's consent on the working path expires.
@DisplayName("ICE pair retained across two restarts")
class RetainedPairDoubleRestartTest {
    private static final IceTimers TIMERS = new IceTimers(Duration.ofMillis(50), StunRetransmission.UDP,
            Duration.ofSeconds(39), Duration.ofMillis(500), Duration.ofMillis(500), Duration.ofSeconds(2),
            Duration.ofSeconds(4), Duration.ofSeconds(5), Duration.ofSeconds(5));

    @Test
    @DisplayName("single restart: the peer keeps the retained path (control)")
    void singleRestart() throws Exception {
        run(false);
    }

    @Test
    @DisplayName("second restart before the first connected: the peer keeps the retained path")
    void doubleRestart() throws Exception {
        run(true);
    }

    private static void run(boolean secondRestart) throws Exception {
        var forward = new AtomicBoolean(true);
        try (var peers = new IceTestPeers(
                IceTestPeers.loopbackBuilder().role(IceRole.CONTROLLING).timers(TIMERS),
                IceTestPeers.loopbackBuilder().role(IceRole.CONTROLLED).timers(TIMERS),
                _ -> forward.get(), _ -> forward.get())) {
            peers.gather();
            peers.awaitConnected(Duration.ofSeconds(10));
            forward.set(false);
            Thread.sleep(1000);
            var mark = peers.secondEvents.size();
            var a = peers.first;
            var b = peers.second;
            // offer 1 (A restarts), answered by B with new credentials, as PeerConnection drives the agents
            a.restart(IceParameters.generate(false));
            b.restart(IceParameters.generate(false));
            b.setRemoteParameters(a.localParameters());
            a.setRemoteParameters(b.localParameters());
            if (secondRestart) {
                // offer 2 before generation 1 connected; B has not seen it yet
                a.restart(IceParameters.generate(false));
            }
            // three consent expiries: the retained path works all along on loopback
            Thread.sleep(12_000);
            var after = peers.secondEvents.subList(mark, peers.secondEvents.size());
            var lost = after.stream().filter(event -> event instanceof IceEvent.StateChanged(var state)
                    && state != IceTransportState.CONNECTED || event instanceof IceEvent.SelectedPairChanged).toList();
            assertTrue(lost.isEmpty(), "B lost consent on the retained pair, which A answers with 401: " + lost
                    + "; B " + b.statistics());
            assertTrue(b.selectedPair().isPresent(), "B lost its selected pair: " + b.statistics());
            assertTrue(a.selectedPair().isPresent(), "A lost its selected pair: " + a.statistics());
        }
    }
}
