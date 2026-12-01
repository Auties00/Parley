package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Resolution;
import com.github.auties00.parley.media.Vp8FrameMetadata;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers what a send pipeline records of each frame it takes; `FrameInfoBenchmark` gates its allocation.
@DisplayName("send pipeline frame information")
class FrameInfoTest {
    @Test
    @DisplayName("records an audio frame's key-frame flag and capture time, and no picture size")
    void audio() {
        var resolutions = new HashMap<String, Resolution>();
        var captured = Instant.ofEpochSecond(1_700_000_000L);
        var frame = EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.allocate(160), 960, false).withCaptureTime(captured);
        var info = TransportBackend.frameInfo(frame, "", resolutions);
        assertFalse(info.keyFrame());
        assertEquals(OptionalInt.empty(), info.width());
        assertEquals(OptionalInt.empty(), info.height());
        assertEquals(Optional.of(captured), info.captureTime());
        assertTrue(resolutions.isEmpty());
    }

    @Test
    @DisplayName("records a video frame's picture size and keeps it as the layer's last one")
    void video() {
        var resolutions = new HashMap<>(Map.of("l", new Resolution(320, 180)));
        var metadata = new Vp8FrameMetadata(OptionalInt.of(1), 15, OptionalInt.empty(), OptionalInt.empty(), false,
                OptionalInt.empty(), false, Optional.of(new Resolution(1280, 720)), OptionalLong.empty(), List.of());
        var frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.allocate(100), 3000, true).withMetadata(metadata);
        var info = TransportBackend.frameInfo(frame, "h", resolutions);
        assertTrue(info.keyFrame());
        assertEquals(OptionalInt.of(1280), info.width());
        assertEquals(OptionalInt.of(720), info.height());
        assertEquals(Optional.empty(), info.captureTime());
        assertEquals(Map.of("l", new Resolution(320, 180), "h", new Resolution(1280, 720)), resolutions);
    }
}
