package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.stats.MediaSourceStats;
import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import com.github.auties00.parley.stats.RemoteInboundRtpStreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that `close()`, which leaves each sender its track, keeps the media-source objects of those tracks and the
/// `mediaSourceId` of the outbound-rtp objects that name them (webrtc-stats sections 4.3 and 8.11).
@DisplayName("media source of a closed connection")
@Timeout(value = 90, unit = TimeUnit.SECONDS)
class MediaSourceAfterCloseTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    @Test
    @DisplayName("is kept while the sender holds the track")
    void keptAfterClose() throws Exception {
        try (var a = peer(); var b = peer()) {
            var microphone = LocalTrack.audio("mic");
            var sender = a.addTrack(microphone, "s");
            a.setLocalDescription(a.createOffer());
            assertTrue(a.awaitIceGatheringComplete(TIMEOUT));
            b.setRemoteDescription(a.localDescription().orElseThrow());
            b.setLocalDescription(b.createAnswer());
            assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
            a.setRemoteDescription(b.localDescription().orElseThrow());
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            for (var index = 0; a.getStats().all(RemoteInboundRtpStreamStats.class).isEmpty(); index++) {
                assertTrue(System.nanoTime() < deadline, "no receiver report arrived");
                var payload = new byte[80];
                payload[0] = 0x08;
                microphone.write(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(payload), index * 960L, false));
                Thread.sleep(20);
            }
            var open = a.getStats().all(OutboundRtpStreamStats.class).getFirst();
            var source = open.mediaSourceId().orElseThrow();
            a.close();
            assertEquals(Optional.of(microphone), sender.track(), "the sender still holds its track");
            var closed = a.getStats();
            var outbound = closed.all(OutboundRtpStreamStats.class);
            assertEquals(1, outbound.size(), "the closed connection reports the outbound-rtp object");
            assertEquals(open.mediaSourceId(), outbound.getFirst().mediaSourceId(),
                    "the outbound-rtp object's mediaSourceId after close");
            assertTrue(closed.get(source, MediaSourceStats.class).isPresent(), source + " after close: "
                    + closed.stats().keySet());
        }
    }
}
