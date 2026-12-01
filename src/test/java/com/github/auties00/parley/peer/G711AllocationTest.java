package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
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

/// G.711 has one bitrate, 64 kbit/s (RFC 3551 section 4.5.14): an encoding that sends PCMU cannot use more, so the
/// allocation gives it no more and leaves the rest of the estimate to the video track beside it, as it does for
/// Opus with its codec cap.
@DisplayName("allocation of a G.711 audio encoding")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class G711AllocationTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    @Test
    @DisplayName("a PCMU encoding is targeted at most the codec's 64 kbit/s")
    void pcmuCap() throws Exception {
        var microphone = LocalTrack.audio("mic");
        var camera = LocalTrack.video("cam");
        var stop = new AtomicBoolean();
        var writer = Thread.ofVirtual().start(() -> {
            for (var index = 0; !stop.get(); index++) {
                try {
                    microphone.write(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(new byte[160]), index * 160L,
                            false));
                    camera.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(new byte[1200]), index * 1800L,
                            index % 60 == 0));
                } catch (IllegalStateException ended) {
                    return;
                }
                try {
                    Thread.sleep(20);
                } catch (InterruptedException exception) {
                    return;
                }
            }
        });
        var a = peer();
        var b = peer();
        try {
            a.addTransceiver(microphone, TransceiverInit.of(TransceiverDirection.SENDONLY))
                    .setCodecPreferences(List.of(Codec.pcmu()));
            a.addTransceiver(camera, TransceiverInit.of(TransceiverDirection.SENDONLY));
            a.setLocalDescription(a.createOffer());
            assertTrue(a.awaitIceGatheringComplete(TIMEOUT));
            b.setRemoteDescription(a.localDescription().orElseThrow());
            b.setLocalDescription(b.createAnswer());
            assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
            a.setRemoteDescription(b.localDescription().orElseThrow());
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (microphone.targetBitrate().isEmpty() || camera.targetBitrate().isEmpty()) {
                assertTrue(System.nanoTime() < deadline, "the tracks never got a target");
                Thread.sleep(10);
            }
            var end = System.nanoTime() + Duration.ofSeconds(3).toNanos();
            while (System.nanoTime() < end) {
                var target = microphone.targetBitrate().orElseThrow();
                assertTrue(target <= 64_000, "the PCMU encoder is targeted " + target
                        + " bit/s, more than G.711's 64 kbit/s, while the camera gets "
                        + camera.targetBitrate().orElseThrow());
                Thread.sleep(50);
            }
        } finally {
            stop.set(true);
            a.close();
            b.close();
            writer.join(2000);
        }
    }
}
