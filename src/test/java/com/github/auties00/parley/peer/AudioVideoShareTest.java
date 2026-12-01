package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the split of the estimate between a microphone and a camera with default encodings: an Opus encoding
/// without a `maxBitrate` asks for 32 kbit/s per channel, so the camera gets the rest instead of an equal share.
@DisplayName("audio and video share of the estimate")
class AudioVideoShareTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    @Test
    @DisplayName("gives a camera the estimate a default Opus microphone does not need")
    void defaultEncodings() throws Exception {
        try (var a = connection(); var b = connection()) {
            var mic = LocalTrack.audio("mic");
            var cam = LocalTrack.video("cam");
            a.addTrack(mic, "s");
            a.addTrack(cam, "s");
            a.setLocalDescription(a.createOffer());
            assertTrue(a.awaitIceGatheringComplete(TIMEOUT));
            b.setRemoteDescription(a.localDescription().orElseThrow());
            b.setLocalDescription(b.createAnswer());
            assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
            a.setRemoteDescription(b.localDescription().orElseThrow());
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            // 20 ms of audio and a video frame of the camera's target every 40 ms, until the measured overheads
            // settle; the estimate stays at 300 kbit/s, its floor, start and ceiling
            var micTarget = 0L;
            var camTarget = 0L;
            var start = System.nanoTime();
            for (var index = 0; index < 400; index++) {
                mic.write(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.allocate(80), index * 960L, false));
                if (index % 2 == 0) {
                    var size = (int) Math.max(200, cam.targetBitrate().orElse(100_000) / 8 / 25);
                    var frame = ByteBuffer.allocate(size);
                    frame.put(0, (byte) (index == 0 ? 0x10 : 0x11));
                    cam.write(EncodedFrame.of(MediaKind.VIDEO, frame, index / 2 * 3600L, index == 0));
                }
                micTarget = mic.targetBitrate().orElse(0);
                camTarget = cam.targetBitrate().orElse(0);
                if (index >= 100 && micTarget <= 32_000 && camTarget >= 3 * micTarget) {
                    break;
                }
                var wait = start + (index + 1) * 20_000_000L - System.nanoTime();
                if (wait > 0) {
                    Thread.sleep(Duration.ofNanos(wait));
                }
            }
            assertTrue(micTarget > 0 && micTarget <= 32_000, "microphone target " + micTarget);
            // what is left of the camera's allocation after its headers and the FEC of its one-packet frames
            assertTrue(camTarget >= 3 * micTarget,
                    "camera target " + camTarget + " beside a microphone at " + micTarget);
        }
    }

    /// {@return a loopback connection whose estimate stays at 300 kbit/s}
    private static PeerConnection connection() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .bitrates(new Bitrates(300_000, 300_000, 300_000))
                .build());
    }
}
