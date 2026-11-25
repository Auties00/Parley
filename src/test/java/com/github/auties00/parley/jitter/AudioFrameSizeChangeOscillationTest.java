package com.github.auties00.parley.jitter;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.OpusFormat;
import com.github.auties00.parley.payload.TestPackets;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// An Opus sender whose clock runs slightly slow, on a network without jitter or loss, that switches its frame
/// duration between 10 ms and 60 ms every two seconds (as libopus does with the network's frame-length adaptation).
/// The buffer runs dry by the clock difference and conceals it, which is all it needs to do: its delay never runs
/// above the target. Yet it skips buffered frames to shrink the delay ("acceleration") and conceals again for each,
/// so real audio is thrown away and the concealment is several times the clock difference.
@DisplayName("an Opus stream that changes its frame duration from a sender with a slow clock")
class AudioFrameSizeChangeOscillationTest {
    private final AtomicLong now = new AtomicLong(7_000_000_000L);
    private final MonotonicClock clock = now::get;

    @ParameterizedTest(name = "{0} ppm")
    @ValueSource(ints = {200, 500})
    @DisplayName("plays every frame without skipping any, concealing only the clock difference")
    void noSkips(int ppm) {
        var buffer = AudioPlayoutBuffer.create(OpusFormat.defaults(), AudioPlayoutConfig.defaults().withClock(clock));
        var start = now.get();
        var seconds = 120;
        var timestamp = 0L;
        var sequence = 0;
        var played = 0;
        while (timestamp < 48_000L * seconds) {
            // 10 ms CELT frames for two seconds, then 60 ms ones (three 20 ms frames, code 3) for two seconds
            var shortFrames = timestamp / 96_000 % 2 == 0;
            var payload = shortFrames ? new byte[]{(byte) 0xF0, 1, 2, 3} : new byte[]{(byte) 0xFB, 3, 1, 2, 3};
            var arrival = start + timestamp * 1_000_000_000L / 48_000 * (1_000_000L + ppm) / 1_000_000L;
            while (now.get() < arrival) {
                now.addAndGet(1_000_000L);
                for (var outcome = buffer.poll(); outcome.isPresent(); outcome = buffer.poll()) {
                    if (outcome.get() instanceof AudioPlayout.Frame) {
                        played++;
                    }
                }
            }
            buffer.insert(TestPackets.packet(111, sequence == 0, sequence & 0xFFFF, timestamp,
                    ByteBuffer.wrap(payload)), now.get());
            sequence++;
            timestamp += shortFrames ? 480 : 2880;
        }
        var statistics = buffer.statistics();
        // The sender's clock falls behind by ppm parts per million of the stream: 24 ms or 60 ms in two minutes
        var driftSamples = 48_000L * seconds * ppm / 1_000_000L;
        assertEquals(0, statistics.removedSamplesForAcceleration(), "samples skipped to shrink the delay; "
                + statistics.packetsDiscarded() + " packets discarded, " + statistics.concealedSamples()
                + " samples concealed, " + played + " of " + sequence + " frames played");
        assertTrue(statistics.concealedSamples() <= driftSamples + 2 * 2880, statistics.concealedSamples()
                + " samples concealed for a clock difference of " + driftSamples);
    }
}
