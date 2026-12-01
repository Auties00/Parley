package com.github.auties00.parley.peer;

import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// webrtc-stats section 8.1: "The RTCOutboundRtpStreamStats is created when the RTP sender is configured by setting
/// a local or remote SDP answer". The peers here never connect, so the transport is never wired, and the sender the
/// answer configured must still report its outbound-rtp object, with zero counters and no codec yet.
@DisplayName("outbound-rtp before the transport connects")
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class OutboundStatsBeforeTransportTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    /// {@return `sdp` without its candidates, so the peers never find a path to each other}
    private static String withoutCandidates(String sdp) {
        return sdp.replaceAll("a=candidate:[^\r\n]*\r\n", "");
    }

    @Test
    @DisplayName("exists once the answer configured the sender")
    void createdByTheAnswer() throws Exception {
        try (var offerer = peer(); var answerer = peer()) {
            offerer.addTrack(LocalTrack.audio("mic"), "s");
            offerer.setLocalDescription(offerer.createOffer());
            assertTrue(offerer.awaitIceGatheringComplete(TIMEOUT));
            answerer.setRemoteDescription(JsepDescription.offer(
                    withoutCandidates(offerer.localDescription().orElseThrow().sdp())));
            answerer.setLocalDescription(answerer.createAnswer());
            assertTrue(answerer.awaitIceGatheringComplete(TIMEOUT));
            offerer.setRemoteDescription(JsepDescription.answer(
                    withoutCandidates(answerer.localDescription().orElseThrow().sdp())));
            assertEquals(SignalingState.STABLE, offerer.signalingState());
            assertFalse(offerer.getTransceivers().getFirst().currentDirection().isEmpty(),
                    "the answer configured the sender");
            Thread.sleep(1000);
            var outbound = offerer.getStats().all(OutboundRtpStreamStats.class);
            assertEquals(1, outbound.size(), "outbound-rtp objects in " + offerer.getStats().stats().keySet());
            assertEquals(0, outbound.getFirst().packetsSent());
            assertTrue(outbound.getFirst().codecId().isEmpty());
        }
    }
}
