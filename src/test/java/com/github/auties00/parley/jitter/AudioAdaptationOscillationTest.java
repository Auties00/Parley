package com.github.auties00.parley.jitter;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.OpusFormat;
import com.github.auties00.parley.payload.TestPackets;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.util.PriorityQueue;
import java.util.Random;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// On a stationary network (no loss, no clock drift, delays drawn uniformly from a fixed range) the delay of
/// [AudioPlayoutBuffer] settles: it neither keeps skipping on-time frames nor keeps concealing frames it then has to
/// skip again, which it did while the actual delay was measured from the newest packet's own arrival.
@DisplayName("AudioPlayoutBuffer adaptation on a stationary network")
class AudioAdaptationOscillationTest {
    private record Arrival(long at, long order, RtpPacket packet) {
    }

    @ParameterizedTest(name = "{0} ms of uniform jitter")
    @ValueSource(ints = {60, 100})
    @DisplayName("does not keep both skipping and stretching once the delay settled")
    void stationaryJitter(int jitterMillis) {
        var now = new AtomicLong(1_000_000_000L);
        MonotonicClock clock = now::get;
        var buffer = AudioPlayoutBuffer.create(OpusFormat.defaults(), AudioPlayoutConfig.defaults().withClock(clock));
        // seed: a fixed jitter draw per case, so the skip and stretch counts the assertion bounds are reproducible
        var random = new Random(jitterMillis);
        var queue = new PriorityQueue<Arrival>((a, b) -> a.at != b.at ? Long.compare(a.at, b.at)
                : Long.compare(a.order, b.order));
        var frames = 15_000;
        for (var index = 0; index < frames; index++) {
            var payload = ByteBuffer.wrap(new byte[]{(byte) 0xF8, (byte) index, 1, 2});
            var packet = TestPackets.packet(111, index == 0, (1000 + index) & 0xFFFF, 960L * index, payload);
            var sent = now.get() + index * 20_000_000L;
            queue.add(new Arrival(sent + 30_000_000L + random.nextInt(jitterMillis + 1) * 1_000_000L, index,
                    packet));
        }
        var end = now.get() + frames * 20_000_000L + 1_000_000_000L;
        var warmUp = now.get() + 20_000_000_000L;
        var removedAtWarmUp = -1L;
        var insertedAtWarmUp = -1L;
        while (now.get() < end) {
            while (!queue.isEmpty() && queue.peek().at <= now.get()) {
                buffer.insert(queue.poll().packet, now.get());
            }
            while (buffer.poll().isPresent()) {
                // Drains every outcome due now
            }
            if (removedAtWarmUp < 0 && now.get() >= warmUp) {
                removedAtWarmUp = buffer.statistics().removedSamplesForAcceleration();
                insertedAtWarmUp = buffer.statistics().insertedSamplesForDeceleration();
            }
            now.addAndGet(1_000_000L);
        }
        var statistics = buffer.statistics();
        var removedAfterWarmUp = (statistics.removedSamplesForAcceleration() - removedAtWarmUp) / 960;
        var insertedAfterWarmUp = (statistics.insertedSamplesForDeceleration() - insertedAtWarmUp) / 960;
        // After the first 20 s, a settled buffer adapts rarely: allow one adaptation each way per 10 s (28 each)
        assertTrue(removedAfterWarmUp <= 28 && insertedAfterWarmUp <= 28, "after warm-up the buffer skipped "
                + removedAfterWarmUp + " on-time frames and stretched " + insertedAfterWarmUp
                + " times over 280 s; " + statistics);
    }
}
