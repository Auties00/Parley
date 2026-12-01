package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.stats.IceCandidatePairStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers a bitrate ceiling lowered by `setConfiguration` on a connected peer: the new ceiling reaches the running
/// transports at once, also when it is below the minimum they were built with.
@DisplayName("bitrate ceiling update")
class BitrateCeilingUpdateTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    /// {@return a connection gathering loopback UDP candidates only, with `bitrates`}
    private static PeerConnection loopback(Bitrates bitrates) {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .bitrates(bitrates)
                .build());
    }

    @Test
    @DisplayName("applies a ceiling below the transport's minimum to the running congestion controller")
    void ceilingBelowMinimum() throws Exception {
        try (var a = loopback(new Bitrates(300_000, 300_000, 2_000_000)); var b = loopback(Bitrates.DEFAULT)) {
            a.addTrack(LocalTrack.video("cam"));
            a.setLocalDescription(a.createOffer());
            assertTrue(a.awaitIceGatheringComplete(TIMEOUT));
            b.setRemoteDescription(a.localDescription().orElseThrow());
            b.setLocalDescription(b.createAnswer());
            assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
            a.setRemoteDescription(b.localDescription().orElseThrow());
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            assertTrue(outgoing(a) >= 300_000, "the floor holds before the update: " + outgoing(a));
            var current = a.getConfiguration();
            a.setConfiguration(current.toBuilder().bitrates(new Bitrates(50_000, 100_000, 100_000))
                    .threadFactory(current.threadFactory()).clock(current.clock()).build());
            assertTrue(outgoing(a) <= 100_000, "the new ceiling applies at once: " + outgoing(a));
        }
    }

    /// {@return the send estimate of the selected candidate pair, in bits per second}
    private static double outgoing(PeerConnection pc) {
        return pc.getStats().all(IceCandidatePairStats.class).stream()
                .filter(pair -> pair.availableOutgoingBitrate().isPresent())
                .mapToDouble(pair -> pair.availableOutgoingBitrate().getAsDouble()).findFirst().orElseThrow();
    }
}
