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

/// An encoding's `maxBitrate` caps its encoder target (webrtc-pc `RTCRtpEncodingParameters`) also when it is below
/// the lowest bitrate Parley otherwise gives an encoding of its kind.
@DisplayName("a maxBitrate below the kind's minimum allocation")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class MaxBitrateBelowMinimumTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);
    // Below the 30 kbit/s video minimum
    private static final long MAX_BITRATE = 10_000;

    private static PeerConnection peer() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }

    @Test
    @DisplayName("the video encoder target never exceeds maxBitrate")
    void videoTargetWithinMaxBitrate() throws Exception {
        var track = LocalTrack.video("t");
        var stop = new AtomicBoolean();
        var a = peer();
        var b = peer();
        var writer = Thread.ofVirtual().start(() -> {
            var payload = new byte[1200];
            for (var index = 0; !stop.get(); index++) {
                try {
                    ((LocalEncodedTrack) track).write(EncodedFrame.of(MediaKind.VIDEO,
                            ByteBuffer.wrap(payload.clone()), index * 3000L, index % 60 == 0));
                    Thread.sleep(20);
                } catch (InterruptedException | IllegalStateException ended) {
                    return;
                }
            }
        });
        try {
            var sender = a.addTrack(track, "s");
            var parameters = sender.getParameters();
            sender.setParameters(parameters.withEncodings(List.of(
                    parameters.encodings().getFirst().withMaxBitrate(MAX_BITRATE))));
            a.setLocalDescription(a.createOffer());
            assertTrue(a.awaitIceGatheringComplete(TIMEOUT));
            b.setRemoteDescription(a.localDescription().orElseThrow());
            b.setLocalDescription(b.createAnswer());
            assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
            a.setRemoteDescription(b.localDescription().orElseThrow());
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (track.targetBitrate().isEmpty()) {
                assertTrue(System.nanoTime() < deadline, "the track never got a target");
                Thread.sleep(10);
            }
            var end = System.nanoTime() + Duration.ofSeconds(2).toNanos();
            while (System.nanoTime() < end) {
                var target = track.targetBitrate().orElseThrow();
                assertTrue(target <= MAX_BITRATE, "the encoder target " + target + " bit/s exceeds maxBitrate");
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
