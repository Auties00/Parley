package com.github.auties00.parley.peer;

import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// [OutboundRtpStreamStats#codecId()] is documented as an empty optional before the first packet, but a send stream
/// that has sent nothing reports its configured payload type as the last one used, so the outbound statistics name a
/// codec from the moment the stream exists.
@DisplayName("outbound codec id before the first packet")
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class OutboundCodecIdBeforeFirstPacketTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    @Test
    @DisplayName("names no codec on an outbound-rtp object whose stream has sent no packet")
    void noCodecBeforeFirstPacket() throws Exception {
        try (var a = peer(); var b = peer()) {
            a.addTrack(LocalTrack.audio("mic"), List.of());
            a.addTrack(LocalTrack.video("cam"), List.of());
            a.setLocalDescription(a.createOffer());
            assertTrue(a.awaitIceGatheringComplete(TIMEOUT));
            b.setRemoteDescription(a.localDescription().orElseThrow());
            b.setLocalDescription(b.createAnswer());
            assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
            a.setRemoteDescription(b.localDescription().orElseThrow());
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var outbound = a.getStats().all(OutboundRtpStreamStats.class);
            assertFalse(outbound.isEmpty(), "the send streams are reported");
            for (var stream : outbound) {
                assertEquals(0, stream.packetsSent(), "nothing was written: " + stream);
                assertTrue(stream.codecId().isEmpty(), stream.kind() + " stream names codec " + stream.codecId()
                        + " before its first packet");
            }
        }
    }
}
