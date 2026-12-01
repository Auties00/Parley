package com.github.auties00.parley.peer;

import com.github.auties00.parley.jitter.AudioPlayoutBuffer;
import com.github.auties00.parley.jitter.AudioPlayoutConfig;
import com.github.auties00.parley.jitter.FeedbackSink;
import com.github.auties00.parley.jitter.VideoAssemblerConfig;
import com.github.auties00.parley.jitter.VideoFrameAssembler;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the statistics of a receive stream whose sender switches codec on the same SSRC: the counters of the audio
/// buffers and video assemblers the stream used are summed, so none decreases when another buffer takes over or a
/// renegotiation closes one.
@DisplayName("statistics of a receive stream across codec switches")
class StreamStatisticsTest {
    /// The components of the statistics records that are gauges, not counters.
    private static final Set<String> GAUGES = Set.of("jitter", "targetDelay", "sampleRate",
            "estimatedPlayoutTimestamp", "audioLevel", "synchronizationDelay", "frameWidth", "frameHeight",
            "framesPerSecond");

    /// Fails unless no counter of `after` is below the one of `before`, two records of the same type.
    static void assertNonDecreasing(Record before, Record after, String label) throws Exception {
        for (var component : before.getClass().getRecordComponents()) {
            if (GAUGES.contains(component.getName())) {
                continue;
            }
            var earlier = component.getAccessor().invoke(before);
            var later = component.getAccessor().invoke(after);
            var decreased = switch (earlier) {
                case Long value -> (Long) later < value;
                case Double value -> (Double) later < value - 1e-9;
                case Duration value -> ((Duration) later).compareTo(value) < 0;
                default -> false;
            };
            assertTrue(!decreased, label + ": " + component.getName() + " went from " + earlier + " to " + later);
        }
    }

    /// {@return an audio packet of `payloadType` with 160 payload bytes}
    private static RtpPacket audio(int payloadType, int sequence) throws Exception {
        var buffer = ByteBuffer.allocate(12 + 160);
        buffer.put((byte) 0x80).put((byte) payloadType).putShort((short) sequence).putInt(sequence * 160)
                .putInt(0x01020304);
        return RtpPacket.parse(buffer.position(12 + 160).flip());
    }

    /// {@return a VP8 packet of `payloadType` carrying a whole 640x480 key frame}
    private static RtpPacket video(int payloadType, int sequence) throws Exception {
        var buffer = ByteBuffer.allocate(23);
        buffer.put((byte) 0x80).put((byte) (0x80 | payloadType)).putShort((short) sequence)
                .putInt(sequence * 3000).putInt(0x01020304).put((byte) 0x10)
                .put(new byte[]{0x10, 0x02, 0x00, (byte) 0x9d, 0x01, 0x2a, (byte) 0x80, 0x02, (byte) 0xe0, 0x01});
        return RtpPacket.parse(buffer.flip());
    }

    @Test
    @DisplayName("the audio counters sum every buffer, live or closed by a renegotiation")
    void audio() throws Exception {
        var running = new AtomicBoolean(true);
        var config = AudioPlayoutConfig.defaults().withDelayRange(Duration.ofMillis(40), Duration.ofSeconds(1));
        var playouts = new AudioPlayouts(Map.of(0, Codec.pcmu(), 8, Codec.pcma()), 0, Optional.empty(),
                codec -> AudioPlayoutBuffer.create(PayloadFormat.of(codec), config),
                loop -> Thread.ofVirtual().start(loop), _ -> {
        }, _ -> {
        }, running::get, Map.of(), _ -> {
        });
        try {
            var sequence = 0;
            for (; sequence < 40; sequence++) {
                playouts.insert(audio(0, sequence), System.nanoTime());
                Thread.sleep(20);
            }
            var first = playouts.statistics();
            assertTrue(first.totalSamplesReceived() > 0, "nothing played: " + first);
            for (; sequence < 60; sequence++) {
                playouts.insert(audio(8, sequence), System.nanoTime());
                Thread.sleep(20);
            }
            var switched = playouts.statistics();
            assertNonDecreasing(first, switched, "after the switch to PCMA");
            assertEquals(60, switched.packetsReceived());
            playouts.retarget(Map.of(8, Codec.pcma()), 8, Map.of());
            var renegotiated = playouts.statistics();
            assertNonDecreasing(switched, renegotiated, "after PCMU's buffer closed");
            assertEquals(60, renegotiated.packetsReceived());
        } finally {
            running.set(false);
            playouts.close();
        }
    }

    @Test
    @DisplayName("audio counters of buffers at different sample rates add up at the higher rate")
    void sampleRates() throws Exception {
        var narrowband = audioStatistics(8000, 8000, Duration.ofSeconds(8000));
        var wideband = audioStatistics(48000, 96000, Duration.ofSeconds(96000));
        var sum = PlayoutTotals.add(narrowband, wideband);
        assertEquals(48000, sum.sampleRate());
        assertEquals(48000 + 96000, sum.totalSamplesReceived());
        assertEquals(Duration.ofSeconds(3), sum.totalSamplesDuration());
        assertEquals(Duration.ofSeconds(48000 + 96000), sum.jitterBufferDelay());
        assertEquals(sum.totalSamplesReceived(), PlayoutTotals.add(wideband, narrowband).totalSamplesReceived());
        assertNonDecreasing(PlayoutTotals.scale(narrowband, 48000), sum, "the sum");
    }

    /// {@return audio statistics at `rate` with `samples` received and emitted and a delay sum of `delay`}
    private static com.github.auties00.parley.jitter.AudioPlayoutStatistics audioStatistics(int rate, long samples,
                                                                                            Duration delay) {
        return new com.github.auties00.parley.jitter.AudioPlayoutStatistics(10, 0, 0, Duration.ZERO, delay, delay,
                delay, samples, samples, delay, 0, 0, 0, 0, 0, Duration.ofMillis(60), rate, Optional.empty(),
                java.util.OptionalDouble.empty(), 0, Duration.ZERO);
    }

    @Test
    @DisplayName("the video counters sum every assembler, live or retired")
    void video() throws Exception {
        var running = new AtomicBoolean(true);
        var frames = new AtomicInteger();
        var assemblers = new VideoAssemblers(Map.of(96, Codec.vp8(), 97, Codec.vp8()), 96,
                codec -> VideoFrameAssembler.create(PayloadFormat.of(codec), VideoAssemblerConfig.defaults(),
                        FeedbackSink.NONE), loop -> Thread.ofVirtual().start(loop), _ -> {
        }, _ -> frames.incrementAndGet(), running::get);
        try {
            var sequence = 0;
            for (; sequence < 10; sequence++) {
                assemblers.insert(video(96, sequence), System.nanoTime());
            }
            awaitFrames(frames, 10);
            var first = assemblers.statistics();
            assertEquals(10, first.framesReceived());
            for (; sequence < 20; sequence++) {
                assemblers.insert(video(97, sequence), System.nanoTime());
            }
            awaitFrames(frames, 20);
            var deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos();
            while (assemblers.all().size() > 1 && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertEquals(1, assemblers.all().size(), "the assembler switched away from is retired");
            var switched = assemblers.statistics();
            assertNonDecreasing(first, switched, "after the switch");
            assertEquals(20, switched.framesReceived());
            assertEquals(20, switched.packetsReceived());
            for (; sequence < 25; sequence++) {
                assemblers.insert(video(96, sequence), System.nanoTime());
            }
            awaitFrames(frames, 25);
            var back = assemblers.statistics();
            assertNonDecreasing(switched, back, "after switching back to a retired payload type");
            assertEquals(25, back.framesReceived());
        } finally {
            running.set(false);
            assemblers.close();
        }
    }

    /// Waits until `count` frames were delivered.
    private static void awaitFrames(AtomicInteger frames, int count) throws InterruptedException {
        var deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos();
        while (frames.get() < count && System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
        assertEquals(count, frames.get(), "frames delivered");
    }
}
