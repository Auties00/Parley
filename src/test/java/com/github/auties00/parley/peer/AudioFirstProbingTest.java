package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.stats.IceCandidatePairStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the initial bandwidth probes of a call whose microphone sends before its camera, the usual order: audio
/// carries no probe, so the probes start with the first video packet rather than with the first packet.
@DisplayName("probing after audio")
class AudioFirstProbingTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    @Test
    @DisplayName("raises the estimate with the initial probes when audio is sent 100 ms before the first video frame")
    void audioFirst() throws Exception {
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
            // Without the initial probes the estimate stays under 400 kbit/s until the first probe of an
            // application-limited sender, 5 s later, and with initial probes the congestion window cut in two under
            // 700 kbit/s; a probed loopback path reaches several Mbit/s, so a loaded host passes the bound too
            var estimate = 0.0;
            var start = System.nanoTime();
            for (var tick = 0; tick < 200 && estimate < 1_000_000; tick++) {
                mic.write(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.allocate(80), tick * 960L, false));
                if (tick >= 5 && tick % 2 == 1) {
                    var size = (int) Math.clamp(cam.targetBitrate().orElse(100_000) / 8 / 25, 200, 12_000);
                    var frame = ByteBuffer.allocate(size);
                    frame.put(0, (byte) (tick == 5 ? 0x10 : 0x11));
                    cam.write(EncodedFrame.of(MediaKind.VIDEO, frame, tick / 2 * 3600L, tick == 5));
                }
                if (tick % 5 == 4) {
                    estimate = a.getStats().all(IceCandidatePairStats.class).stream()
                            .filter(pair -> pair.availableOutgoingBitrate().isPresent())
                            .mapToDouble(pair -> pair.availableOutgoingBitrate().getAsDouble()).findFirst().orElse(0);
                }
                var wait = start + (tick + 1) * 20_000_000L - System.nanoTime();
                if (wait > 0) {
                    Thread.sleep(Duration.ofNanos(wait));
                }
            }
            assertTrue(estimate >= 1_000_000, "estimate 4 s after the first audio packet: " + estimate);
        }
    }

    /// {@return a connection gathering loopback UDP candidates only, with the default bitrates}
    private static PeerConnection connection() {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .build());
    }
}
