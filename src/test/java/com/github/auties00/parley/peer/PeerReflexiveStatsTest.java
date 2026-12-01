package com.github.auties00.parley.peer;

import com.github.auties00.parley.ice.IceCandidateType;
import com.github.auties00.parley.stats.IceCandidateStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The statistics of a remote peer-reflexive candidate, whose address was learnt from a connectivity check rather
/// than signalled: webrtc-pc and webrtc-stats keep that address from the application.
@DisplayName("remote peer-reflexive candidate statistics")
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class PeerReflexiveStatsTest {
    /// How long a step may take.
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    /// {@return a connection gathering loopback UDP candidates only}
    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    @Test
    @DisplayName("withholds the address of a remote candidate learnt from a check, in the field and in the id")
    void addressWithheld() throws Exception {
        try (var offerer = peer(); var answerer = peer()) {
            offerer.createDataChannel("d");
            offerer.setLocalDescription(offerer.createOffer());
            assertTrue(offerer.awaitIceGatheringComplete(TIMEOUT));
            var offer = offerer.localDescription().orElseThrow().sdp().lines()
                    .filter(line -> !line.startsWith("a=candidate:"))
                    .collect(Collectors.joining("\r\n", "", "\r\n"));
            answerer.setRemoteDescription(JsepDescription.offer(offer));
            answerer.setLocalDescription(answerer.createAnswer());
            assertTrue(answerer.awaitIceGatheringComplete(TIMEOUT));
            offerer.setRemoteDescription(answerer.localDescription().orElseThrow());
            assertTrue(answerer.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var remote = answerer.getStats().all(IceCandidateStats.class).stream()
                    .filter(IceCandidateStats::remote).toList();
            var reflexive = remote.stream()
                    .filter(candidate -> candidate.candidateType() == IceCandidateType.PEER_REFLEXIVE).toList();
            assertFalse(reflexive.isEmpty(), "the offerer is known from its checks only: " + remote);
            for (var candidate : reflexive) {
                assertTrue(candidate.address().isEmpty(), "address withheld: " + candidate);
                assertFalse(candidate.id().contains("127.0.0.1"), "id carries no address: " + candidate.id());
            }
        }
    }
}
