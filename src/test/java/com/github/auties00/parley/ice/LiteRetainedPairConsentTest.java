package com.github.auties00.parley.ice;

import com.github.auties00.parley.stun.StunRetransmission;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A lite agent's consent on a pair rests on the checks it receives. Across an ICE restart its selected pair is
/// retained and "keeps carrying data (and consent) under the old credentials until a pair of the new generation is
/// selected"; the full peer keeps checking that pair with the old credentials and the lite agent answers them, but it
/// must also count them as consent, or it expires its own retained pair while the peer still uses it.
@DisplayName("ICE-lite retained pair consent across a restart")
class LiteRetainedPairConsentTest {
    private static final IceTimers TIMERS = new IceTimers(Duration.ofMillis(50), StunRetransmission.UDP,
            Duration.ofSeconds(39), Duration.ofMillis(500), Duration.ofMillis(500), Duration.ofSeconds(2),
            Duration.ofSeconds(4), Duration.ofSeconds(5), Duration.ofSeconds(5));

    @Test
    @DisplayName("the lite agent keeps sending on the retained pair while the full peer keeps checking it")
    void liteKeepsRetainedPair() throws Exception {
        var forward = new AtomicBoolean(true);
        try (var peers = new IceTestPeers(
                IceTestPeers.loopbackBuilder().role(IceRole.CONTROLLING).timers(TIMERS),
                IceTestPeers.loopbackBuilder().lite(true).timers(TIMERS),
                _ -> forward.get(), _ -> forward.get())) {
            peers.gather();
            peers.awaitConnected(Duration.ofSeconds(10));
            forward.set(false);
            var full = peers.first;
            var lite = peers.second;
            Thread.sleep(1000);
            var mark = peers.secondEvents.size();
            // the full agent offers an ICE restart, the lite agent answers it; the new generation has no candidates yet
            full.restart(IceParameters.generate(false));
            lite.restart(IceParameters.generate(true));
            lite.setRemoteParameters(full.localParameters());
            full.setRemoteParameters(lite.localParameters());
            Thread.sleep(12_000);
            var after = peers.secondEvents.subList(mark, peers.secondEvents.size());
            var lost = after.stream().filter(event -> event instanceof IceEvent.StateChanged(var state)
                    && state != IceTransportState.CONNECTED || event instanceof IceEvent.SelectedPairChanged).toList();
            assertTrue(full.selectedPair().isPresent(), "the full agent lost its pair: " + full.statistics());
            assertTrue(lost.isEmpty(), "the lite agent expired the retained pair the full peer still checks: "
                    + lost + "; lite " + lite.statistics());
            assertDoesNotThrow(() -> lite.send(ByteBuffer.wrap(new byte[]{(byte) 0x80, 0, 1, 2})),
                    "the lite agent cannot send any more");
        }
    }
}
