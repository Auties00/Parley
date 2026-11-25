package com.github.auties00.parley.jitter;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.DepacketizerConfig;
import com.github.auties00.parley.payload.OpusFormat;
import com.github.auties00.parley.payload.TestPackets;
import com.github.auties00.parley.rtp.NtpTime;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Regression test for the sign of the `abs-capture-time` capture clock offset, which the extension's specification
/// defines as "Capture NTP Clock = Sender NTP Clock + Capture Clock Offset": a frame captured at capture-clock time
/// `T` with an offset `O` was captured at `T - O` on the sender's clock, the clock
/// [com.github.auties00.parley.media.EncodedFrame#captureTime()] is on.
@DisplayName("AudioPlayoutBuffer capture times from an abs-capture-time with a capture clock offset")
class CaptureClockOffsetSignTest {
    private static final int ABS_CAPTURE_TIME = 5;

    private static final Instant CAPTURE = Instant.parse("2026-11-21T10:00:00Z");

    @ParameterizedTest(name = "offset {0} ms")
    @ValueSource(longs = {500, -1_250})
    @DisplayName("dates each frame on the sender's clock: the capture timestamp minus the offset")
    void offset(long offsetMillis) {
        var now = new AtomicLong(1_000_000_000L);
        MonotonicClock clock = now::get;
        var buffer = AudioPlayoutBuffer.create(OpusFormat.defaults(), AudioPlayoutConfig.defaults().withClock(clock)
                .withDepacketizer(DepacketizerConfig.none().withAbsCaptureTimeExtensionId(ABS_CAPTURE_TIME)));
        // A signed Q32.32 number of seconds
        var offset = Math.floorDiv(offsetMillis, 1_000) << 32
                | Math.floorMod(offsetMillis, 1_000) * (1L << 32) / 1_000;
        var frames = new ArrayList<Instant>();
        var timestamps = new ArrayList<Long>();
        for (var index = 0; index < 20; index++) {
            var value = ByteBuffer.allocate(16).putLong(NtpTime.fromInstant(CAPTURE.plusMillis(index * 20L)))
                    .putLong(offset).array();
            buffer.insert(TestPackets.packet(111, index == 0, index, index * 960L, 1,
                    ByteBuffer.wrap(new byte[]{(byte) 0xF8, (byte) index, 1, 2}), Map.of(ABS_CAPTURE_TIME, value),
                    List.of()), now.get());
            for (var step = 0; step < 20; step++) {
                now.addAndGet(1_000_000L);
                buffer.poll().ifPresent(outcome -> {
                    if (outcome instanceof AudioPlayout.Frame(var frame, var duration)) {
                        frames.add(frame.captureTime().orElseThrow());
                        timestamps.add(frame.rtpTimestamp());
                    }
                });
            }
        }
        assertFalse(frames.isEmpty());
        for (var index = 0; index < frames.size(); index++) {
            var expected = CAPTURE.plusMillis(timestamps.get(index) / 48 - offsetMillis);
            var actual = frames.get(index);
            assertTrue(Math.abs(Duration.between(expected, actual).toNanos()) < 1_000,
                    "expected " + expected + " on the sender's clock, got " + actual);
        }
    }
}
