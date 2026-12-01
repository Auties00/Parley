package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.stats.InboundRtpStreamStats;
import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that audio `inbound-rtp` and `outbound-rtp` objects leave out `firCount` and `pliCount`, and audio
/// `outbound-rtp` objects `encodingIndex`, the members webrtc-stats says "MUST NOT exist for audio".
///
/// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
@DisplayName("video-only members of audio RTP stream statistics")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class AudioVideoOnlyStatsMembersTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    @Test
    @DisplayName("an audio inbound-rtp and outbound-rtp object has no firCount, pliCount or encodingIndex")
    void audioStreams() throws Exception {
        var track = LocalTrack.audio("mic");
        var stop = new AtomicBoolean();
        var writer = Thread.ofVirtual().start(() -> {
            for (var index = 0; !stop.get(); index++) {
                try {
                    track.write(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(new byte[]{0x78, 1, 2, 3}),
                            index * 960L, true));
                    Thread.sleep(20);
                } catch (InterruptedException | IllegalStateException exception) {
                    return;
                }
            }
        });
        var a = peer();
        var b = peer();
        try {
            a.addTransceiver(track, TransceiverInit.of(TransceiverDirection.SENDONLY));
            a.setLocalDescription(a.createOffer());
            assertTrue(a.awaitIceGatheringComplete(TIMEOUT));
            b.setRemoteDescription(a.localDescription().orElseThrow());
            b.setLocalDescription(b.createAnswer());
            assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
            a.setRemoteDescription(b.localDescription().orElseThrow());
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            OutboundRtpStreamStats outbound = null;
            InboundRtpStreamStats inbound = null;
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (System.nanoTime() < deadline && (outbound == null || inbound == null)) {
                outbound = a.getStats().all(OutboundRtpStreamStats.class).stream()
                        .filter(stats -> stats.packetsSent() > 0).findFirst().orElse(null);
                inbound = b.getStats().all(InboundRtpStreamStats.class).stream().findFirst().orElse(null);
                Thread.sleep(100);
            }
            assertTrue(outbound != null && inbound != null, "no audio RTP stream statistics");
            assertEquals(OptionalLong.empty(), outbound.firCount(), outbound.toString());
            assertEquals(OptionalLong.empty(), outbound.pliCount(), outbound.toString());
            assertEquals(OptionalInt.empty(), outbound.encodingIndex(), outbound.toString());
            assertEquals(OptionalLong.empty(), inbound.firCount(), inbound.toString());
            assertEquals(OptionalLong.empty(), inbound.pliCount(), inbound.toString());
        } finally {
            stop.set(true);
            a.close();
            b.close();
            writer.join(2000);
        }
    }
}
