package com.github.auties00.parley.peer;

import com.github.auties00.parley.stats.IceCandidateStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers webrtc-pc's administratively prohibited candidates at the API: `addIceCandidate` accepts a candidate on a
/// port of the Fetch bad port list without an error, and the connection never uses it.
@DisplayName("addIceCandidate on a bad port")
class ProhibitedCandidateTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    /// {@return a connection gathering loopback UDP candidates only}
    private static PeerConnection loopback() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    @Test
    @DisplayName("resolves for a candidate on port 25 and lists it nowhere, while one on an ordinary port is kept")
    void badPort() throws Exception {
        try (var a = loopback(); var b = loopback()) {
            var channel = a.createDataChannel("x");
            a.setLocalDescription(a.createOffer());
            assertTrue(a.awaitIceGatheringComplete(TIMEOUT));
            b.setRemoteDescription(a.localDescription().orElseThrow());
            b.setLocalDescription(b.createAnswer());
            assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
            a.setRemoteDescription(b.localDescription().orElseThrow());
            assertTrue(channel.awaitOpen(TIMEOUT));
            assertDoesNotThrow(() -> b.addIceCandidate(IceCandidateInit.of("candidate:9 1 udp 2130706431 127.0.0.1 25 typ host", "0")));
            assertDoesNotThrow(() -> b.addIceCandidate(IceCandidateInit.of("candidate:8 1 udp 2130706431 127.0.0.1 39999 typ host", "0")));
            var remotes = b.getStats().all(IceCandidateStats.class).stream().filter(IceCandidateStats::remote).toList();
            assertTrue(remotes.stream().anyMatch(candidate -> candidate.port() == 39999), remotes::toString);
            assertFalse(remotes.stream().anyMatch(candidate -> candidate.port() == 25), remotes::toString);
        }
    }
}
