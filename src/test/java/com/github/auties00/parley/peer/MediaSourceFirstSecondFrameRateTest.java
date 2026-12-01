package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.stats.MediaSourceStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.OptionalDouble;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// webrtc-stats `RTCVideoSourceStats.framesPerSecond` must not exist in the first second of the object's lifetime.
/// The connection runs on a manual clock, so the source's age is exact.
@DisplayName("frame rate of a video media source in its first second")
class MediaSourceFirstSecondFrameRateTest {
    @Test
    @DisplayName("is absent until the source is a second old, then counts the frames of the last second")
    void absentInFirstSecond() {
        var nanos = new AtomicLong(5_000_000_000L);
        try (var pc = PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .clock(nanos::get)
                .build())) {
            var camera = LocalTrack.video("cam");
            pc.addTrack(camera, List.of("s"));
            var attached = source(pc).framesPerSecond();
            for (var index = 0; index < 45; index++) {
                if (index == 15) {
                    // half a second at 30 frames a second
                    var halfSecond = source(pc).framesPerSecond();
                    assertEquals(OptionalDouble.empty(), halfSecond, "half a second after the attachment");
                }
                camera.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(new byte[]{0x10, 1, 2, 3}),
                        index * 3000L, index == 0).withCodec(Codec.vp8()));
                nanos.addAndGet(33_333_333L);
            }
            var later = source(pc).framesPerSecond();
            assertAll(
                    () -> assertEquals(OptionalDouble.empty(), attached, "at attachment"),
                    () -> assertTrue(later.isPresent() && Math.abs(later.getAsDouble() - 30) <= 1,
                            "a second and a half after the attachment, at 30 frames a second: " + later));
        }
    }

    private static MediaSourceStats source(PeerConnection pc) {
        var sources = pc.getStats().all(MediaSourceStats.class);
        assertEquals(1, sources.size(), "one media source: " + sources);
        return sources.getFirst();
    }
}
