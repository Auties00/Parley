package com.github.auties00.parley.jitter;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.OpusFormat;
import com.github.auties00.parley.payload.TestPackets;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Optional;
import java.util.PriorityQueue;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A buffered audio packet whose timestamp falls inside the frame played before it (the earlier packet's payload says
/// it lasts longer than the step to the next timestamp, as a peer may send) is never played and never removed: the
/// schedule jumps past it, and the buffer only looks at timestamps at or after its schedule. The packet stays in the
/// buffer for good, so the buffer never runs empty again: [AudioPlayoutBuffer#hasBufferedFrames()] stays `true` after
/// everything was played, and every rule that applies to an empty buffer stops working, among them the recovery of a
/// late packet after a DTX silence (the speech after a long silence from a slow sender clock is never played).
@DisplayName("an audio packet the schedule jumped past")
class AudioStrandedPacketTest {
    private record Arrival(long at, long order, RtpPacket packet) {
    }

    @Test
    @DisplayName("leaves the buffer, so it empties and plays the speech after a DTX silence")
    void stranded() {
        var now = new AtomicLong(1_000_000_000L);
        MonotonicClock clock = now::get;
        var buffer = AudioPlayoutBuffer.create(OpusFormat.defaults(), AudioPlayoutConfig.defaults()
                .withDelayRange(Duration.ofMillis(60), Duration.ofSeconds(2)).withClock(clock));
        var queue = new PriorityQueue<Arrival>((a, b) -> a.at != b.at ? Long.compare(a.at, b.at)
                : Long.compare(a.order, b.order));
        // The sender's clock runs 2000 ppm slow, as in AudioDtxDriftTest
        var frameNanos = 20_040_000L;
        var sequence = 4000;
        var timestamp = 100_000L;
        var sent = now.get();
        var order = 0L;
        int[] counts = {250, 100 * 50, 250};
        for (var segment = 0; segment < 3; segment++) {
            var speech = segment != 1;
            for (var index = 0; index < counts[segment]; index++) {
                ByteBuffer payload;
                if (speech && segment == 0 && index == 0) {
                    // Its TOC says three 20 ms frames, while the timestamps step by 20 ms
                    payload = ByteBuffer.wrap(new byte[]{(byte) 0xFB, 3, (byte) segment, (byte) index, 1, 2});
                } else if (speech) {
                    payload = ByteBuffer.wrap(new byte[]{(byte) 0xF8, (byte) segment, (byte) index, 1, 2, 3});
                } else if (index % 20 == 0) {
                    payload = ByteBuffer.wrap(new byte[]{(byte) 0xF8});
                } else {
                    payload = null;
                }
                if (payload != null) {
                    queue.add(new Arrival(sent + 40_000_000L, order++, TestPackets.packet(111, speech && index == 0,
                            sequence & 0xFFFF, timestamp & 0xFFFFFFFFL, payload)));
                    sequence++;
                }
                timestamp += 960;
                sent += frameNanos;
            }
        }
        var end = sent + 3_000_000_000L;
        var secondSpeechPlayed = 0;
        while (now.get() < end) {
            while (!queue.isEmpty() && queue.peek().at <= now.get()) {
                buffer.insert(queue.poll().packet, now.get());
            }
            Optional<AudioPlayout> outcome;
            while ((outcome = buffer.poll()).isPresent()) {
                if (outcome.get() instanceof AudioPlayout.Frame(var played, var duration)
                        && played.data().remaining() > 2 && played.data().get(1) == 2) {
                    secondSpeechPlayed++;
                }
            }
            now.addAndGet(1_000_000L);
        }
        assertTrue(secondSpeechPlayed >= 245, "only " + secondSpeechPlayed
                + " of 250 speech frames after the silence were played; " + buffer.statistics());
        assertFalse(buffer.hasBufferedFrames(), "the buffer still holds frames 3 s after the last packet");
    }
}
