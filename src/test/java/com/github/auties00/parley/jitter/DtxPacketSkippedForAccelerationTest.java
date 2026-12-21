package com.github.auties00.parley.jitter;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.OpusFormat;
import com.github.auties00.parley.payload.TestPackets;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// An Opus sender with discontinuous transmission on a loss-free path of a constant 40 ms: 2 s of speech, then 6 s
/// of silence carried by a one-byte DTX packet every 400 ms. The application held the stream at a 1 s
/// `jitterBufferTarget` during the speech and cleared it as the silence began, so the buffer plays a second above
/// its new target and holds the next DTX packet while it plays one. The acceleration rule ("more than two frames
/// above it skips one frame to shrink it") then skips a DTX packet: the next buffered packet no longer follows the
/// last one played in sequence, so the 380 ms up to it are handed out as [AudioPlayout.Missing] (packet loss
/// concealment of audio that was neither lost nor late, counted as concealment events and as non-silent concealed
/// samples) instead of [AudioPlayout.Silence], each time the rule fires during the silence. No packet is lost, late
/// or reordered here, and the buffer never decelerates, so no outcome should be `Missing`.
@DisplayName("AudioPlayoutBuffer shrinking its delay during a DTX silence")
class DtxPacketSkippedForAccelerationTest {
    @Test
    @DisplayName("fills the silence with Silence outcomes, never with concealment")
    void noConcealmentInSilence() {
        var now = new AtomicLong(1_000_000_000L);
        MonotonicClock clock = now::get;
        var buffer = AudioPlayoutBuffer.create(OpusFormat.defaults(), AudioPlayoutConfig.defaults()
                .withClock(clock).withJitterBufferTarget(Duration.ofMillis(1000)));
        // 100 speech frames of 20 ms, then a DTX packet every 20th tick (400 ms) for 6 s
        var sent = now.get();
        var sendTimes = new ArrayList<Long>();
        var packets = new ArrayList<RtpPacket>();
        var sequence = 31000;
        for (var tick = 0; tick < 100 + 300; tick++) {
            ByteBuffer payload;
            if (tick < 100) {
                var bytes = new byte[40];
                bytes[0] = 0x48;
                payload = ByteBuffer.wrap(bytes);
            } else if ((tick - 100) % 20 == 0) {
                payload = ByteBuffer.wrap(new byte[]{(byte) 0x48});
            } else {
                continue;
            }
            packets.add(TestPackets.packet(111, tick == 0, sequence++ & 0xFFFF, 90_000L + tick * 960L, payload));
            sendTimes.add(sent + tick * 20_000_000L);
        }
        var next = 0;
        var cleared = false;
        List<String> missing = new ArrayList<>();
        while (now.get() < sent + 9_000_000_000L) {
            if (!cleared && now.get() >= sent + 100 * 20_000_000L) {
                buffer.clearJitterBufferTarget();
                cleared = true;
            }
            while (next < packets.size() && sendTimes.get(next) + 40_000_000L <= now.get()) {
                buffer.insert(packets.get(next++), now.get());
            }
            Optional<AudioPlayout> outcome;
            while ((outcome = buffer.poll()).isPresent()) {
                if (outcome.get() instanceof AudioPlayout.Missing(var timestamp, var duration, _)) {
                    missing.add((now.get() - sent) / 1_000_000 + " ms");
                }
            }
            now.addAndGet(1_000_000L);
        }
        var statistics = buffer.statistics();
        assertEquals(List.of(), missing, "Missing outcomes on a loss-free path, at these times since the first packet "
                + "was sent; " + statistics.removedSamplesForAcceleration() + " samples removed for acceleration, "
                + statistics.insertedSamplesForDeceleration() + " inserted for deceleration, "
                + statistics.concealmentEvents() + " concealment events, "
                + (statistics.concealedSamples() - statistics.silentConcealedSamples())
                + " non-silent concealed samples");
    }
}
