package com.github.auties00.parley.peer;

import com.github.auties00.parley.ice.IceGatheringState;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the order of the events a remote offer applied during glare raises over real loopback transports: webrtc-pc
/// chains a complete `setLocalDescription({type: "rollback"})` before it sets the offer, so every state change of the
/// rollback, the end of the rolled-back offer's gathering included, comes before the changes of the offer.
@DisplayName("implicit rollback event order")
class ImplicitRollbackEventOrderTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    @Test
    @DisplayName("raises the gathering change of the implicit rollback before the offer's signaling change and track")
    void rollbackBeforeOffer() throws Exception {
        var configuration = Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build();
        try (var a = PeerConnection.create(configuration); var b = PeerConnection.create(configuration)) {
            a.addTrack(LocalTrack.audio("a"), "sa");
            b.addTrack(LocalTrack.audio("b"), "sb");
            var offer = a.setLocalDescription();
            var events = b.events();
            b.setLocalDescription();
            var gathering = new PeerConnectionEvent.IceGatheringStateChanged(IceGatheringState.GATHERING);
            var seen = new ArrayList<PeerConnectionEvent>();
            while (!seen.contains(gathering)) {
                var event = events.next(TIMEOUT);
                assertTrue(event.isPresent(), "the local offer did not start gathering: " + seen);
                seen.add(event.get());
            }
            seen.clear();
            b.setRemoteDescription(offer);
            var remoteOffer = new PeerConnectionEvent.SignalingStateChanged(SignalingState.HAVE_REMOTE_OFFER);
            var ended = new PeerConnectionEvent.IceGatheringStateChanged(IceGatheringState.NEW);
            while (!seen.contains(ended) || !seen.contains(remoteOffer)
                    || seen.stream().noneMatch(PeerConnectionEvent.Track.class::isInstance)) {
                var event = events.next(TIMEOUT);
                assertTrue(event.isPresent(), "missing events after " + seen);
                seen.add(event.get());
            }
            var track = seen.indexOf(seen.stream().filter(PeerConnectionEvent.Track.class::isInstance)
                    .findFirst().orElseThrow());
            var stable = seen.indexOf(new PeerConnectionEvent.SignalingStateChanged(SignalingState.STABLE));
            assertTrue(stable >= 0 && stable < seen.indexOf(ended), "the rollback's signaling change first: " + seen);
            assertTrue(seen.indexOf(ended) < seen.indexOf(remoteOffer) && seen.indexOf(ended) < track,
                    "the rollback's gathering change comes before the offer's events: " + seen);
        }
    }
}
