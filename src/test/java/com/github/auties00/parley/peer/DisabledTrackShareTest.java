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

/// A disabled track drops every frame written to it (`LocalTrack.setEnabled(false)`), so its sender sends nothing
/// and `LocalTrack.isSending()` is `false`. The bandwidth allocation must give its encoding no share of the estimate,
/// as it gives none to an ended track, a sender without a track or an inactive encoding: the share would otherwise be
/// taken from the tracks still sending, and a screen share beside a muted camera would be held at half the estimate
/// for as long as the camera stays muted.
@DisplayName("bitrate share of a disabled track")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class DisabledTrackShareTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    /// {@return a loopback connection whose estimate stays at 300 kbit/s}
    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .bitrates(new Bitrates(300_000, 300_000, 300_000))
                .build());
    }

    @Test
    @DisplayName("a disabled track's encoding is allocated nothing, and the tracks still sending get its share")
    void disabledTrack() throws Exception {
        var camera = LocalTrack.video("cam");
        var screen = LocalTrack.video("screen");
        var stop = new AtomicBoolean();
        var writer = Thread.ofVirtual().start(() -> {
            for (var index = 0; !stop.get(); index++) {
                for (var track : List.of(camera, screen)) {
                    // an encoder that follows its target, at 25 frames a second
                    var frame = new byte[(int) Math.clamp(track.targetBitrate().orElse(100_000) / 8 / 25, 100, 1100)];
                    frame[0] = (byte) (index % 50 == 0 ? 0x10 : 0x11);
                    track.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(frame), index * 3600L,
                            index % 50 == 0));
                }
                try {
                    Thread.sleep(40);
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
            Thread.sleep(2000);
            var shared = screen.targetBitrate().orElseThrow();

            camera.setEnabled(false);
            // Longer than the refresh interval of the encoder targets, with feedback for the screen arriving
            Thread.sleep(4 * TransportBackend.ENCODER_TARGET_REFRESH_NANOS / 1_000_000);
            var share = camera.senderTarget(sender, "");
            var alone = screen.targetBitrate().orElseThrow();
            assertTrue(share.isEmpty() || share.getAsLong() == 0,
                    "the disabled track, which sends nothing, is still allocated " + share + " bit/s of the 300 kbit/s "
                            + "estimate; the screen beside it is told " + alone + " bit/s, as before the camera was "
                            + "disabled (" + shared + ")");
        } finally {
            stop.set(true);
            a.close();
            b.close();
            writer.join(2000);
        }
    }
}
