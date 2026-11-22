package com.github.auties00.parley.ice;

import com.github.auties00.parley.stun.StunRetransmission;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// [IceAgent#restart(IceParameters)] accepts new parameters that keep the username fragment and change only the
/// password. The pair retained across that restart must still answer the peer's checks signed with the old password,
/// which name the same fragment as the new generation's, or the peer loses consent on the working path.
@DisplayName("ICE restart that keeps the username fragment")
class SameUfragRestartRetainedPairTest {
    private static final IceTimers TIMERS = new IceTimers(Duration.ofMillis(50), StunRetransmission.UDP,
            Duration.ofSeconds(39), Duration.ofMillis(500), Duration.ofMillis(500), Duration.ofSeconds(2),
            Duration.ofSeconds(4), Duration.ofSeconds(5), Duration.ofSeconds(5));

    @Test
    @DisplayName("the peer keeps consent on the retained pair while the new generation has no pair")
    void retainedPairKeepsConsent() throws Exception {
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
            var sameUfrag = new IceParameters(a.localParameters().usernameFragment(),
                    IceParameters.generate().password(), false);
            a.restart(sameUfrag);
            b.restart(IceParameters.generate(false));
            b.setRemoteParameters(a.localParameters());
            a.setRemoteParameters(b.localParameters());
            Thread.sleep(12_000);
            var after = peers.secondEvents.subList(mark, peers.secondEvents.size());
            var lost = after.stream().filter(event -> event instanceof IceEvent.StateChanged(var state)
                    && state != IceTransportState.CONNECTED || event instanceof IceEvent.SelectedPairChanged).toList();
            assertTrue(lost.isEmpty(), "B lost consent on the retained pair: " + lost + "; B " + b.statistics());
        }
    }
}
