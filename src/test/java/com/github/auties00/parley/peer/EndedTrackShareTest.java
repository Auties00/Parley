package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// A track that ended sends nothing more (`LocalTrack.stop()`), so the bandwidth allocation gives its encoding no
/// share of the estimate, which would otherwise be taken from the tracks still sending, as it gives none to a sender
/// without a track.
@DisplayName("bitrate share of an ended track")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class EndedTrackShareTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    @Test
    @DisplayName("an ended track's encoding is allocated nothing")
    void endedTrack() throws Exception {
        var camera = LocalTrack.video("cam");
        var screen = LocalTrack.video("screen");
        var stop = new AtomicBoolean();
        var writer = Thread.ofVirtual().start(() -> {
            var payload = new byte[1200];
            for (var index = 0; !stop.get(); index++) {
                for (var track : List.of(camera, screen)) {
                    try {
                        track.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(payload.clone()), index * 3000L,
                                index % 60 == 0));
                    } catch (IllegalStateException ended) {
                        // the camera ended
                    }
                }
                try {
                    Thread.sleep(15);
                } catch (InterruptedException exception) {
                    return;
                }
            }
        });
        var a = peer();
        var b = peer();
        try {
            var sender = a.addTrack(camera, "s");
            a.addTrack(screen, "s");
            a.setLocalDescription(a.createOffer());
            assertTrue(a.awaitIceGatheringComplete(TIMEOUT));
            b.setRemoteDescription(a.localDescription().orElseThrow());
            b.setLocalDescription(b.createAnswer());
            assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
            a.setRemoteDescription(b.localDescription().orElseThrow());
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (camera.targetBitrate().isEmpty() || screen.targetBitrate().isEmpty()) {
                assertTrue(System.nanoTime() < deadline, "the tracks never got a target");
                Thread.sleep(10);
            }
            camera.stop();
            // Longer than the refresh interval of the encoder targets, with feedback for the screen arriving
            Thread.sleep(3 * TransportBackend.ENCODER_TARGET_REFRESH_NANOS / 1_000_000);
            var share = camera.senderTarget(sender, "");
            assertTrue(share.isEmpty() || share.getAsLong() == 0,
                    "the ended track is still allocated " + share + " bit/s of the estimate");
        } finally {
            stop.set(true);
            a.close();
            b.close();
            writer.join(2000);
        }
    }
}
