package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.stats.CodecStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.HashMap;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The ids of codec statistics across a renegotiation that maps a payload type to another codec: webrtc-stats
/// never reuses the id of a statistics object for another object (a codec object is revived under its id only when
/// the same codec is used again), and Parley names a codec object after its transport and payload type alone.
@DisplayName("codec statistics ids across a payload type remapping")
@Timeout(value = 90, unit = TimeUnit.SECONDS)
class CodecStatsIdReuseTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    @Test
    @DisplayName("never reports another codec under the id of a codec object reported before")
    void remappedPayloadType() throws Exception {
        try (var a = peer(); var b = peer()) {
            var camera = LocalTrack.video("cam");
            a.addTransceiver(camera, TransceiverInit.of(TransceiverDirection.SENDONLY));
            a.setLocalDescription(a.createOffer());
            assertTrue(a.awaitIceGatheringComplete(TIMEOUT));
            b.setRemoteDescription(a.localDescription().orElseThrow());
            b.setLocalDescription(b.createAnswer());
            assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
            a.setRemoteDescription(b.localDescription().orElseThrow());
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            for (var index = 0; index < 30; index++) {
                camera.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(new byte[]{0x10, 1, 0, 1, 2, 3}),
                        index * 3000L, index == 0).withCodec(Codec.vp8()));
                Thread.sleep(20);
            }
            var before = new HashMap<String, String>();
            a.getStats().all(CodecStats.class).forEach(codec -> before.put(codec.id(), codec.mimeType()));
            assertFalse(before.isEmpty(), "the VP8 stream names its codec");
            // the next offer of the peer maps payload type 96 to VP9 and 98 to VP8
            b.setLocalDescription(b.createOffer());
            assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
            var offer = b.localDescription().orElseThrow().sdp()
                    .replace("a=rtpmap:96 VP8/90000", "a=rtpmap:96 VP9/90000\r\na=fmtp:96 profile-id=0")
                    .replace("a=rtpmap:98 VP9/90000", "a=rtpmap:98 VP8/90000")
                    .replace("a=fmtp:98 profile-id=0\r\n", "");
            b.setLocalDescription(JsepDescription.rollback());
            a.setRemoteDescription(JsepDescription.offer(offer));
            a.setLocalDescription(a.createAnswer());
            for (var index = 30; index < 80; index++) {
                camera.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(new byte[]{(byte) 0x8C, 1, 0, 1, 2, 3}),
                        index * 3000L, index == 30).withCodec(Codec.vp9()));
                Thread.sleep(20);
            }
            var after = a.getStats().all(CodecStats.class);
            assertTrue(after.stream().anyMatch(codec -> codec.mimeType().equals("video/VP9")),
                    "the VP9 stream names its codec");
            for (var codec : after) {
                var earlier = before.get(codec.id());
                if (earlier != null) {
                    assertEquals(earlier, codec.mimeType(), "codec object " + codec.id() + " changed codec");
                }
            }
        }
    }
}
