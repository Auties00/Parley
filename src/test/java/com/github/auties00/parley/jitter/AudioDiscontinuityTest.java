package com.github.auties00.parley.jitter;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.OpusFormat;
import com.github.auties00.parley.payload.TestPackets;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers how [AudioPlayoutBuffer] follows a stream that breaks its timeline on one MID: a new SSRC, RTP timestamps
/// that jump ahead or back, and a numbering that jumps on the same SSRC. Packets arrive steadily on a manual clock;
/// playout must go on within a frame instead of stalling, filling with silence or draining a second of real audio.
@DisplayName("audio playout discontinuities")
class AudioDiscontinuityTest {
    /// The SSRC of the first source.
    private static final long SSRC = 0x1234_5678L;

    /// The manual time.
    private final AtomicLong now = new AtomicLong(1_000_000_000L);

    /// The clock reading `now`.
    private final MonotonicClock clock = now::get;

    /// The outcomes of a jump: played frames after it, concealed and silent time after it, the samples skipped
    /// to drain the delay, the packets discarded, and how long the first frame after it took.
    private record Result(int framesAfter, long gapMillis, long removedMillis, long discarded,
                          long firstFrameMillis, long reanchors) {
    }

    /// Sends 20 ms Opus packets for 2 s, applies the jump at the next packet, and observes 16 s more.
    private Result run(long timestampJump, int sequenceJump, boolean newSsrc) {
        var buffer = AudioPlayoutBuffer.create(OpusFormat.defaults(), AudioPlayoutConfig.defaults()
                .withClock(clock));
        var timestamp = 7_000L;
        var sequence = 3_000;
        var ssrc = SSRC;
        var jumped = false;
        var framesAfter = 0;
        var gapNanos = 0L;
        var firstFrame = -1L;
        var discardedBefore = 0L;
        for (var ms = 0; ms < 18_000; ms++) {
            if (ms % 20 == 0) {
                if (ms == 2_000) {
                    timestamp += timestampJump;
                    sequence = (sequence + sequenceJump) & 0xFFFF;
                    ssrc = newSsrc ? 0x0BAD_CAFEL : ssrc;
                    jumped = true;
                    discardedBefore = buffer.statistics().packetsDiscarded();
                }
                var payload = ByteBuffer.wrap(new byte[]{(byte) 0xF8, (byte) sequence, 1, 2});
                buffer.insert(TestPackets.packet(111, false, sequence, timestamp & 0xFFFF_FFFFL, ssrc, payload,
                        Map.of(), List.of()), now.get());
                sequence = (sequence + 1) & 0xFFFF;
                timestamp += 960;
            }
            now.addAndGet(1_000_000);
            Optional<AudioPlayout> outcome;
            while ((outcome = buffer.poll()).isPresent()) {
                if (!jumped) {
                    continue;
                }
                switch (outcome.get()) {
                    case AudioPlayout.Frame _ -> {
                        framesAfter++;
                        if (firstFrame < 0) {
                            firstFrame = ms - 2_000;
                        }
                    }
                    case AudioPlayout.Missing missing -> gapNanos += missing.duration().toNanos();
                    case AudioPlayout.Silence silence -> gapNanos += silence.duration().toNanos();
                }
            }
        }
        var statistics = buffer.statistics();
        return new Result(framesAfter, gapNanos / 1_000_000, statistics.removedSamplesForAcceleration() / 48,
                statistics.packetsDiscarded() - discardedBefore, firstFrame, buffer.reanchors());
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource({
            "timestamps 10 s ahead, 480000, 0, false",
            "timestamps 2 s ahead, 96000, 0, false",
            "timestamps 1 s behind, -48000, 0, false",
            "timestamps 10 s behind, -480000, 0, false",
            "a new SSRC with random numbers ahead, 1234567890, 23456, true",
            "a new SSRC with random numbers behind, -1234567890, -23456, true",
            "random timestamps and sequence numbers on the same SSRC, 987654321, 12345, false"
    })
    @DisplayName("re-anchors the timeline and keeps playing when the stream's timestamps or source jump")
    void jump(String name, long timestampJump, int sequenceJump, boolean newSsrc) {
        var result = run(timestampJump, sequenceJump, newSsrc);
        assertTrue(result.reanchors() >= 1, name + ": not re-anchored, " + result);
        assertTrue(result.firstFrameMillis() >= 0 && result.firstFrameMillis() <= 100,
                name + ": first frame after the jump at " + result.firstFrameMillis() + " ms, " + result);
        assertTrue(result.gapMillis() <= 100, name + ": " + result.gapMillis() + " ms concealed, " + result);
        assertTrue(result.removedMillis() <= 100, name + ": " + result.removedMillis() + " ms skipped, " + result);
        assertTrue(result.discarded() <= 2, name + ": " + result.discarded() + " packets discarded, " + result);
        assertTrue(result.framesAfter() >= 795, name + ": " + result.framesAfter() + " frames played, " + result);
    }

    @Test
    @DisplayName("leaves a timeline that agrees with the arrivals alone: a loss burst, a pause the timestamps "
            + "count, a reordered packet")
    void noFalseReanchor() {
        var buffer = AudioPlayoutBuffer.create(OpusFormat.defaults(), AudioPlayoutConfig.defaults()
                .withClock(clock));
        var sequence = 100;
        var timestamp = 0L;
        for (var index = 0; index < 400; index++) {
            // 3 s of loss at 100, a 2 s pause the timestamps count at 200, a pair swapped at 300
            if (index == 100) {
                sequence += 150;
                timestamp += 150 * 960;
                now.addAndGet(3_000_000_000L);
            }
            if (index == 200) {
                timestamp += 100 * 960;
                now.addAndGet(2_000_000_000L);
            }
            var send = index == 300 ? sequence + 1 : index == 301 ? sequence - 1 : sequence;
            var sendTimestamp = index == 300 ? timestamp + 960 : index == 301 ? timestamp - 960 : timestamp;
            buffer.insert(TestPackets.packet(111, false, send & 0xFFFF, sendTimestamp,
                    ByteBuffer.wrap(new byte[]{(byte) 0xF8, (byte) index, 1, 2})), now.get());
            sequence++;
            timestamp += 960;
            now.addAndGet(20_000_000);
            while (buffer.poll().isPresent()) {
                // drained
            }
        }
        assertEquals(0, buffer.reanchors());
    }
}
