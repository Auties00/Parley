package com.github.auties00.parley.jitter;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.OpusFormat;
import com.github.auties00.parley.payload.TestPackets;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// An Opus sender (20 ms frames, one packet every 20 ms) moves its RTP timestamps back mid-stream while its sequence
/// numbers continue (a new timestamp base after an encoder or pipeline restart), which the buffer follows by
/// re-anchoring its timeline. The network swaps two packets at the discontinuity: the first packet of the new
/// timestamps arrives just before the last packet of the old ones. That one late straggler must cost at most itself;
/// the speech after the discontinuity must still be played.
@DisplayName("AudioPlayoutBuffer with a reordered straggler across a timestamp discontinuity")
class AudioStragglerAcrossTimestampLeapTest {
    @ParameterizedTest(name = "timestamps move by {0} ticks")
    @ValueSource(longs = {-48_000L, -960_000L})
    @DisplayName("plays the frames after the discontinuity")
    void straggler(long leap) {
        var now = new AtomicLong(5_000_000_000L);
        MonotonicClock clock = now::get;
        var buffer = AudioPlayoutBuffer.create(OpusFormat.defaults(), AudioPlayoutConfig.defaults().withClock(clock));
        var count = 600;
        var at = 300;
        var packets = new RtpPacket[count];
        for (var index = 0; index < count; index++) {
            var timestamp = 1_000_000L + 960L * index + (index >= at ? leap : 0);
            packets[index] = TestPackets.packet(111, false, 100 + index, timestamp & 0xFFFF_FFFFL,
                    ByteBuffer.wrap(new byte[]{(byte) 0xF8, (byte) (index >> 8), (byte) index}));
        }
        var swap = packets[at];
        packets[at] = packets[at - 1];
        packets[at - 1] = swap;
        var after = 0;
        for (var index = 0; index < count + 150; index++) {
            if (index < count) {
                buffer.insert(packets[index], now.get());
            }
            for (var step = 0; step < 20; step++) {
                Optional<AudioPlayout> outcome;
                while ((outcome = buffer.poll()).isPresent()) {
                    if (outcome.get() instanceof AudioPlayout.Frame(var frame, var duration)
                            && ((frame.data().get(1) & 0xFF) << 8 | frame.data().get(2) & 0xFF) >= at) {
                        after++;
                    }
                }
                now.addAndGet(1_000_000L);
            }
        }
        assertTrue(after >= count - at - 5, after + " of " + (count - at) + " frames after the discontinuity played; "
                + buffer.statistics());
    }
}
