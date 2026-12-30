package com.github.auties00.parley.jitter;

import com.github.auties00.parley.diagnostics.JfrCapture;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.OpusFormat;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.payload.TestPackets;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.lang.management.ManagementFactory;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers [AudioPlayoutBuffer] on a manual clock: steady playout, loss, reordering, late packets, DTX silence,
/// adaptation to jitter, the `jitterBufferTarget` floor, statistics and closing.
@DisplayName("AudioPlayoutBuffer")
class AudioPlayoutBufferTest {
    /// 20 ms in nanoseconds.
    private static final long FRAME_NANOS = TimeUnit.MILLISECONDS.toNanos(20);

    /// A 20 ms CELT fullband Opus packet.
    private static final byte TOC_20MS = (byte) 0xF8;

    /// The manual time.
    private final AtomicLong now = new AtomicLong(1_000_000_000L);

    /// The clock reading `now`.
    private final MonotonicClock clock = now::get;

    /// {@return a buffer for Opus with a manual clock}
    private AudioPlayoutBuffer opus(AudioPlayoutConfig config) {
        return AudioPlayoutBuffer.create(OpusFormat.defaults(), config.withClock(clock));
    }

    /// {@return the Opus packet of frame `index`}
    private static com.github.auties00.parley.rtp.RtpPacket frame(int index, boolean marker) {
        return TestPackets.packet(111, marker, index & 0xFFFF, index * 960L,
                ByteBuffer.wrap(new byte[]{TOC_20MS, (byte) index, 1, 2}));
    }

    /// {@return the outcomes due while advancing the clock by `frames` frame durations, polling each millisecond}
    private List<AudioPlayout> drain(AudioPlayoutBuffer buffer, int frames) {
        var result = new ArrayList<AudioPlayout>();
        for (var step = 0; step < frames * 20; step++) {
            now.addAndGet(TimeUnit.MILLISECONDS.toNanos(1));
            Optional<AudioPlayout> outcome;
            while ((outcome = buffer.poll()).isPresent()) {
                result.add(outcome.get());
            }
        }
        return result;
    }

    @Test
    @DisplayName("plays a steady stream in order, one frame per 20 ms, after the minimum delay")
    void steady() {
        var buffer = opus(AudioPlayoutConfig.defaults().withDelayRange(Duration.ofMillis(40), Duration.ofSeconds(1)));
        buffer.insert(frame(0, true), now.get());
        assertTrue(buffer.poll().isEmpty());
        var outcomes = new ArrayList<AudioPlayout>();
        for (var i = 1; i <= 50; i++) {
            now.addAndGet(FRAME_NANOS);
            buffer.insert(frame(i, false), now.get());
            buffer.poll().ifPresent(outcomes::add);
        }
        assertEquals(49, outcomes.size());
        for (var i = 0; i < outcomes.size(); i++) {
            var played = assertInstanceOf(AudioPlayout.Frame.class, outcomes.get(i));
            assertEquals(i * 960L, played.frame().rtpTimestamp());
            assertEquals(Duration.ofMillis(20), played.duration());
        }
        var statistics = buffer.statistics();
        assertEquals(51, statistics.packetsReceived());
        assertEquals(49 * 960L, statistics.jitterBufferEmittedCount());
        assertEquals(0, statistics.concealedSamples());
        assertEquals(Duration.ofMillis(40), statistics.targetDelay());
        assertEquals(Duration.ZERO, statistics.jitter());
    }

    @Test
    @DisplayName("counts the jitter buffer emissions and delay totals once per sample, as webrtc-stats defines them")
    void perSampleTotals() {
        var buffer = opus(AudioPlayoutConfig.defaults().withDelayRange(Duration.ofMillis(40), Duration.ofSeconds(1)));
        buffer.insert(frame(0, true), now.get());
        var played = 0;
        for (var i = 1; i <= 50; i++) {
            now.addAndGet(FRAME_NANOS);
            buffer.insert(frame(i, false), now.get());
            if (buffer.poll().isPresent()) {
                played++;
            }
        }
        var statistics = buffer.statistics();
        assertEquals(played * 960L, statistics.jitterBufferEmittedCount());
        assertEquals(statistics.totalSamplesReceived(), statistics.jitterBufferEmittedCount());
        // Every frame waits the 40 ms target in a steady stream, so each of its 960 samples adds 40 ms.
        assertEquals(Duration.ofMillis(40).multipliedBy(played * 960L), statistics.jitterBufferDelay());
        assertEquals(Duration.ofMillis(40).multipliedBy(played * 960L), statistics.jitterBufferTargetDelay());
        assertTrue(statistics.jitterBufferMinimumDelay().compareTo(statistics.jitterBufferTargetDelay()) <= 0);
    }

    @ParameterizedTest
    @ValueSource(strings = {"opus", "pcmu", "pcma"})
    @DisplayName("times a stream by its codec's RTP clock rate: 20 ms packets play as 20 ms frames at a small delay")
    void codecClockRate(String name) {
        var codec = switch (name) {
            case "opus" -> Codec.opus();
            case "pcmu" -> Codec.pcmu();
            default -> Codec.pcma();
        };
        var payloadType = name.equals("opus") ? 111 : name.equals("pcmu") ? 0 : 8;
        // An 8 kHz G.711 packet of 20 ms holds 160 bytes; the Opus packets carry a 20 ms TOC
        var payload = name.equals("opus") ? new byte[]{TOC_20MS, 1, 2, 3} : new byte[160];
        var buffer = AudioPlayoutBuffer.create(PayloadFormat.of(codec), AudioPlayoutConfig.defaults().withClock(clock));
        var step = codec.clockRate() / 50;
        var frames = new ArrayList<AudioPlayout.Frame>();
        for (var i = 0; i < 100; i++) {
            buffer.insert(TestPackets.packet(payloadType, i == 0, i, (long) i * step, ByteBuffer.wrap(payload)),
                    now.get());
            for (var tick = 0; tick < 20; tick++) {
                now.addAndGet(TimeUnit.MILLISECONDS.toNanos(1));
                buffer.poll().ifPresent(outcome -> {
                    if (outcome instanceof AudioPlayout.Frame frame) {
                        frames.add(frame);
                    }
                });
            }
        }
        assertTrue(frames.size() >= 80, frames.size() + " frames played");
        assertTrue(frames.stream().allMatch(frame -> frame.duration().equals(Duration.ofMillis(20))),
                "frame durations " + frames.stream().map(AudioPlayout.Frame::duration).distinct().toList());
        var statistics = buffer.statistics();
        assertEquals(codec.clockRate(), statistics.sampleRate());
        assertTrue(statistics.targetDelay().compareTo(Duration.ofMillis(200)) <= 0,
                "target delay " + statistics.targetDelay());
    }

    @Test
    @DisplayName("counts G.722 in 16 kHz audio samples, two per tick of its 8 kHz RTP clock")
    void g722Samples() {
        var buffer = AudioPlayoutBuffer.create(PayloadFormat.of(Codec.g722()), AudioPlayoutConfig.defaults()
                .withDelayRange(Duration.ofMillis(40), Duration.ofSeconds(1)).withClock(clock));
        // A 20 ms G.722 packet holds 160 bytes: 160 ticks of the RTP clock, 320 audio samples
        buffer.insert(TestPackets.packet(9, true, 0, 0, ByteBuffer.wrap(new byte[160])), now.get());
        var played = 0;
        var lost = 0;
        for (var i = 1; i <= 50; i++) {
            now.addAndGet(FRAME_NANOS);
            if (i != 25) {
                buffer.insert(TestPackets.packet(9, false, i, i * 160L, ByteBuffer.wrap(new byte[160])), now.get());
            }
            var outcome = buffer.poll();
            if (outcome.isPresent()) {
                if (outcome.get() instanceof AudioPlayout.Frame) {
                    played++;
                } else {
                    lost++;
                }
            }
        }
        var statistics = buffer.statistics();
        assertEquals(16000, statistics.sampleRate());
        assertEquals(1, lost);
        assertEquals(played * 320L, statistics.jitterBufferEmittedCount());
        assertEquals(320L, statistics.concealedSamples());
        assertEquals((played + lost) * 320L, statistics.totalSamplesReceived());
        assertEquals(Duration.ofMillis(20L * (played + lost)), statistics.totalSamplesDuration());
        // The average delay per sample is still the 40 ms target
        assertEquals(Duration.ofMillis(40).multipliedBy(played * 320L), statistics.jitterBufferDelay());
    }

    /// {@return the bytes inserting and playing one packet of a steady stream allocates, on average over the second
    /// half of `count` packets of `size`-byte payloads}
    private long allocatedPerPacket(int count, int size) {
        var buffer = opus(AudioPlayoutConfig.defaults().withDelayRange(Duration.ofMillis(40), Duration.ofSeconds(1)));
        var packets = new ArrayList<com.github.auties00.parley.rtp.RtpPacket>(count);
        for (var i = 0; i < count; i++) {
            var payload = new byte[size];
            payload[0] = TOC_20MS;
            payload[1] = (byte) i;
            packets.add(TestPackets.packet(111, i == 0, i & 0xFFFF, i * 960L, ByteBuffer.wrap(payload)));
        }
        var threads = (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();
        var measured = 0L;
        var played = 0;
        for (var i = 0; i < count; i++) {
            var before = threads.getCurrentThreadAllocatedBytes();
            buffer.insert(packets.get(i), now.get());
            now.addAndGet(FRAME_NANOS);
            Optional<AudioPlayout> outcome;
            while ((outcome = buffer.poll()).isPresent()) {
                if (outcome.get() instanceof AudioPlayout.Frame frame) {
                    assertEquals(size, frame.frame().size());
                    played++;
                }
            }
            if (i >= count / 2) {
                measured += threads.getCurrentThreadAllocatedBytes() - before;
            }
        }
        assertTrue(played >= count - 3);
        return measured / (count / 2);
    }

    @Test
    @DisplayName("copies a kept packet's payload once, into the frame it plays")
    void payloadCopiedOnce() {
        allocatedPerPacket(3_000, 1_200);
        var small = allocatedPerPacket(3_000, 8);
        var large = allocatedPerPacket(3_000, 1_208);
        var copies = (large - small) / 1_200.0;
        // Copying the packet and then its payload again made two copies
        assertTrue(copies < 1.5, "a played packet's payload was copied " + copies + " times");
    }

    @Test
    @DisplayName("wakes the playout thread when a packet starts the schedule, not on every packet")
    void wakesOnlyOnStart() {
        var buffer = opus(AudioPlayoutConfig.defaults());
        var played = 0;
        for (var index = 0; index < 100; index++) {
            buffer.insert(frame(index, index == 0), now.get());
            for (var outcome : drain(buffer, 1)) {
                if (outcome instanceof AudioPlayout.Frame) {
                    played++;
                }
            }
        }
        assertTrue(played >= 95, "frames played: " + played);
        assertEquals(1, buffer.insertSignals());
        // An outage longer than the maximum delay stops the schedule; the next packet starts it again
        drain(buffer, 200);
        buffer.insert(frame(400, true), now.get());
        assertEquals(2, buffer.insertSignals());
    }

    @Test
    @DisplayName("hands a blocked next() the frames of a steady stream")
    void blockedNextSteady() throws Exception {
        var buffer = AudioPlayoutBuffer.create(OpusFormat.defaults(), AudioPlayoutConfig.defaults());
        var frames = new java.util.concurrent.atomic.AtomicInteger();
        var reader = Thread.ofVirtual().start(() -> {
            try {
                while (frames.get() < 20) {
                    if (buffer.next(Duration.ofSeconds(5)).orElseThrow() instanceof AudioPlayout.Frame) {
                        frames.incrementAndGet();
                    }
                }
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
            }
        });
        for (var index = 0; index < 40 && reader.isAlive(); index++) {
            buffer.insert(frame(index, index == 0), System.nanoTime());
            Thread.sleep(20);
        }
        reader.join(5_000);
        assertTrue(frames.get() >= 20, "frames played: " + frames.get());
        buffer.close();
    }

    @Test
    @DisplayName("lets a blocked next() sleep until the packet that starts the schedule")
    void idleNext() throws Exception {
        var buffer = AudioPlayoutBuffer.create(OpusFormat.defaults(), AudioPlayoutConfig.defaults());
        var played = new java.util.concurrent.atomic.AtomicReference<AudioPlayout>();
        var reader = Thread.ofVirtual().start(() -> {
            try {
                played.set(buffer.next());
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
            }
        });
        Thread.sleep(500);
        // Polling every 20 ms woke it about 25 times
        assertTrue(buffer.wakeups() <= 1, buffer.wakeups() + " wake-ups before the first packet");
        buffer.insert(frame(0, true), System.nanoTime());
        reader.join(5_000);
        assertTrue(played.get() instanceof AudioPlayout.Frame, "played: " + played.get());
        buffer.close();
    }

    @Test
    @DisplayName("keeps its target delay steady hours into a stream that started just before the timestamp wrap")
    void longStream() {
        var buffer = opus(AudioPlayoutConfig.defaults().withDelayRange(Duration.ofMillis(40), Duration.ofSeconds(1)));
        // The first timestamp unwraps near 2^33; a silence of 2^30 ticks (6.2 hours at 48 kHz) carries the stream
        // past 9.22e9 ticks, where ticks times 10^9 no longer fits a long
        var timestamp = 0xFFFF_0000L;
        var sequence = 0;
        for (var leg = 0; leg < 2; leg++) {
            for (var i = 0; i < 30; i++) {
                buffer.insert(TestPackets.packet(111, i == 0, sequence++ & 0xFFFF, timestamp & 0xFFFF_FFFFL,
                        ByteBuffer.wrap(new byte[]{TOC_20MS, (byte) i, 1, 2})), now.get());
                timestamp += 960;
                drain(buffer, 1);
            }
            timestamp += 1L << 30;
            now.addAndGet((1L << 30) * 1_000_000_000L / 48_000);
        }
        assertEquals(Duration.ofMillis(40), buffer.statistics().targetDelay());
    }

    @Test
    @DisplayName("holds buffered frames through a concealment and holds none once the last frame played")
    void hasBufferedFrames() {
        var buffer = opus(AudioPlayoutConfig.defaults().withDelayRange(Duration.ofMillis(60), Duration.ofSeconds(1)));
        assertFalse(buffer.hasBufferedFrames());
        for (var i = 0; i < 4; i++) {
            if (i != 1) {
                buffer.insert(frame(i, i == 0), now.get());
            }
        }
        var outcomes = new ArrayList<AudioPlayout>();
        var held = new ArrayList<Boolean>();
        for (var step = 0; step < 1000 && (held.isEmpty() || held.getLast()); step++) {
            now.addAndGet(TimeUnit.MILLISECONDS.toNanos(1));
            buffer.poll().ifPresent(outcome -> {
                outcomes.add(outcome);
                held.add(buffer.hasBufferedFrames());
            });
        }
        assertFalse(held.getLast(), "the buffer ran dry: " + outcomes);
        assertInstanceOf(AudioPlayout.Frame.class, outcomes.getLast(), "the last outcome played a frame: " + outcomes);
        var missing = outcomes.indexOf(outcomes.stream().filter(AudioPlayout.Missing.class::isInstance).findFirst()
                .orElseThrow(() -> new AssertionError("the lost frame was concealed: " + outcomes)));
        assertTrue(held.get(missing), "frames still held while the lost one was concealed: " + outcomes);
    }

    @Test
    @DisplayName("reports a lost frame as missing and a late one as discarded")
    void lossAndLate() throws Exception {
        var jfr = JfrCapture.of("parley.AudioPlayout");
        // the event of this buffer alone: another buffer of the JVM may report late packets too
        var connection = "los" + java.util.UUID.randomUUID().toString().substring(0, 12);
        var buffer = com.github.auties00.parley.diagnostics.LogContext.EMPTY.withConnection(connection).call(() ->
                opus(AudioPlayoutConfig.defaults().withDelayRange(Duration.ofMillis(20), Duration.ofSeconds(1))));
        var outcomes = new ArrayList<AudioPlayout>();
        for (var i = 0; i < 10; i++) {
            if (i != 4) {
                buffer.insert(frame(i, i == 0), now.get());
            }
            now.addAndGet(FRAME_NANOS);
            buffer.poll().ifPresent(outcomes::add);
            if (i == 6) {
                buffer.insert(frame(4, false), now.get());
            }
        }
        var missing = outcomes.stream().filter(AudioPlayout.Missing.class::isInstance).toList();
        assertEquals(4 * 960L, ((AudioPlayout.Missing) missing.getFirst()).rtpTimestamp());
        var statistics = buffer.statistics();
        assertEquals(1, statistics.packetsLate());
        try (jfr) {
            var event = jfr.await("parley.AudioPlayout", recorded -> connection.equals(recorded.getString("connection"))
                    && recorded.getLong("packetsLate") > 0);
            assertEquals(1, event.getLong("packetsLate"));
            assertEquals("jitter", event.getString("component"));
        }
        assertEquals(1 + statistics.insertedSamplesForDeceleration() / 960, missing.size());
        assertEquals(960 + statistics.insertedSamplesForDeceleration(), statistics.concealedSamples());
        var frames = outcomes.stream().filter(AudioPlayout.Frame.class::isInstance)
                .map(outcome -> ((AudioPlayout.Frame) outcome).frame().rtpTimestamp() / 960).toList();
        assertEquals(List.of(0L, 1L, 2L, 3L, 5L, 6L), frames.subList(0, 6));
    }

    @Test
    @DisplayName("counts no jitter buffer time as playout delay, only the delay reported after emission")
    void playoutDelayAfterEmission() {
        var buffer = opus(AudioPlayoutConfig.defaults().withDelayRange(Duration.ofMillis(20), Duration.ofSeconds(1)));
        var outcomes = new ArrayList<AudioPlayout>();
        for (var i = 0; i < 10; i++) {
            if (i != 4) {
                buffer.insert(frame(i, i == 0), now.get());
            }
            now.addAndGet(FRAME_NANOS);
            buffer.poll().ifPresent(outcomes::add);
        }
        var statistics = buffer.statistics();
        assertTrue(statistics.concealedSamples() > 0, "the lost frame was concealed");
        assertTrue(statistics.jitterBufferDelay().isPositive(), "frames waited in the buffer");
        assertEquals(statistics.jitterBufferEmittedCount() + statistics.concealedSamples(),
                statistics.totalSamplesReceived());
        // The time in the buffer is jitter buffer delay; webrtc-stats counts the playout delay from emission on
        assertEquals(Duration.ZERO, statistics.totalPlayoutDelay());
        // A device latency of 15 ms after each outcome, concealed ones included: 15 ms per sample handed out
        for (var outcome : outcomes) {
            buffer.reportPlayoutDelay(outcome, Duration.ofMillis(15));
        }
        var reported = buffer.statistics();
        var samples = outcomes.stream().mapToLong(outcome -> outcome.duration().toNanos() * 48 / 1_000_000).sum();
        assertEquals(Duration.ofMillis(15).multipliedBy(samples), reported.totalPlayoutDelay());
        assertEquals(statistics.jitterBufferDelay(), reported.jitterBufferDelay());
        assertThrows(IllegalArgumentException.class,
                () -> buffer.reportPlayoutDelay(outcomes.getFirst(), Duration.ofMillis(-1)));
    }

    @Test
    @DisplayName("grows its delay after running dry instead of discarding every packet that arrives just late")
    void underrun() {
        // No minimum delay: the first packet plays at once, and every later one arrives 5 ms after its instant
        var buffer = opus(AudioPlayoutConfig.defaults());
        var start = now.get();
        var outcomes = new ArrayList<AudioPlayout>();
        for (var i = 0; i < 50; i++) {
            var arrival = start + i * FRAME_NANOS + (i == 0 ? 0 : TimeUnit.MILLISECONDS.toNanos(5));
            while (now.get() < arrival) {
                now.addAndGet(TimeUnit.MILLISECONDS.toNanos(1));
                Optional<AudioPlayout> outcome;
                while ((outcome = buffer.poll()).isPresent()) {
                    outcomes.add(outcome.get());
                }
            }
            buffer.insert(frame(i, i == 0), now.get());
        }
        outcomes.addAll(drain(buffer, 5));
        var frames = outcomes.stream().filter(AudioPlayout.Frame.class::isInstance)
                .map(outcome -> ((AudioPlayout.Frame) outcome).frame().rtpTimestamp() / 960).toList();
        assertEquals(50, frames.size(), "frames played: " + frames);
        for (var i = 0; i < frames.size(); i++) {
            assertEquals(i, frames.get(i));
        }
        assertEquals(0, buffer.statistics().packetsDiscarded());
        var lastFrame = 0;
        for (var i = 0; i < outcomes.size(); i++) {
            if (outcomes.get(i) instanceof AudioPlayout.Frame) {
                lastFrame = i;
            }
        }
        // One concealed frame while the buffer ran dry, then the grown delay holds until the stream ends
        assertEquals(1, outcomes.subList(0, lastFrame).stream().filter(AudioPlayout.Missing.class::isInstance)
                .count());
    }

    @ParameterizedTest(name = "every {0}th packet {1} ms late")
    @CsvSource({"10, 60", "10, 100", "5, 30", "4, 40"})
    @DisplayName("plays the packets a periodic delay holds back once the target covers that delay")
    void periodicDelay(int period, int delayMillis) {
        var buffer = opus(AudioPlayoutConfig.defaults());
        var delay = TimeUnit.MILLISECONDS.toNanos(delayMillis);
        var start = now.get();
        var packets = 1_500;
        var arrivals = new ArrayList<long[]>();
        for (var i = 0; i < packets; i++) {
            arrivals.add(new long[]{start + i * FRAME_NANOS + (i % period == period / 2 ? delay : 0), i});
        }
        arrivals.sort((left, right) -> Long.compare(left[0], right[0]));
        var discardedEarly = -1L;
        for (var arrival : arrivals) {
            // A packet arriving at its playout instant is inserted before the buffer is polled at that instant
            while (now.get() < arrival[0]) {
                while (buffer.poll().isPresent()) {
                    // the outcomes are not checked, only what the buffer discarded
                }
                now.addAndGet(TimeUnit.MILLISECONDS.toNanos(1));
            }
            buffer.insert(frame((int) arrival[1], arrival[1] == 0), now.get());
            if (arrival[1] == 300) {
                discardedEarly = buffer.statistics().packetsDiscarded();
            }
        }
        drain(buffer, 20);
        var statistics = buffer.statistics();
        assertTrue(statistics.targetDelay().toNanos() >= delay, "target " + statistics.targetDelay());
        // Once 300 packets set the percentile, every delayed packet plays: the buffer was discarding about one in
        // `period`, the delay sitting just under the target that covered it
        assertEquals(discardedEarly, statistics.packetsDiscarded(), "discarded after the first 300 packets, target "
                + statistics.targetDelay());
    }

    @Test
    @DisplayName("reorders packets that arrive within the delay")
    void reorder() {
        var buffer = opus(AudioPlayoutConfig.defaults().withDelayRange(Duration.ofMillis(60), Duration.ofSeconds(1)));
        var order = new int[]{0, 2, 1, 3, 5, 4, 6, 7, 8, 9, 10, 11};
        var outcomes = new ArrayList<AudioPlayout>();
        for (var index : order) {
            buffer.insert(frame(index, index == 0), now.get());
            now.addAndGet(FRAME_NANOS);
            buffer.poll().ifPresent(outcomes::add);
        }
        outcomes.addAll(drain(buffer, 2));
        var timestamps = outcomes.stream().filter(AudioPlayout.Frame.class::isInstance)
                .map(outcome -> ((AudioPlayout.Frame) outcome).frame().rtpTimestamp()).toList();
        assertEquals(timestamps.size(), outcomes.size());
        for (var i = 0; i < timestamps.size(); i++) {
            assertEquals(i * 960L, timestamps.get(i));
        }
        assertTrue(timestamps.size() >= 10);
        assertEquals(0, buffer.statistics().packetsLate());
    }

    @Test
    @DisplayName("fills a DTX pause with silence and restarts at the next talkspurt")
    void dtx() {
        var buffer = opus(AudioPlayoutConfig.defaults().withDelayRange(Duration.ofMillis(20), Duration.ofSeconds(1)));
        var outcomes = new ArrayList<AudioPlayout>();
        for (var i = 0; i < 5; i++) {
            buffer.insert(frame(i, i == 0), now.get());
            now.addAndGet(FRAME_NANOS);
            buffer.poll().ifPresent(outcomes::add);
        }
        buffer.insert(TestPackets.packet(111, false, 5, 5 * 960L, ByteBuffer.wrap(new byte[]{TOC_20MS})), now.get());
        outcomes.addAll(drain(buffer, 10));
        var silence = outcomes.stream().filter(AudioPlayout.Silence.class::isInstance).count();
        assertTrue(silence >= 5, "silence outcomes: " + silence);
        assertEquals(0, outcomes.stream().filter(AudioPlayout.Missing.class::isInstance).count());
        buffer.insert(TestPackets.packet(111, true, 6, 15 * 960L, ByteBuffer.wrap(new byte[]{TOC_20MS, 1, 2, 3})),
                now.get());
        var resumed = drain(buffer, 3).stream().filter(AudioPlayout.Frame.class::isInstance).toList();
        assertEquals(15 * 960L, ((AudioPlayout.Frame) resumed.getFirst()).frame().rtpTimestamp());
        assertTrue(buffer.statistics().silentConcealedSamples() > 0);
    }

    @Test
    @DisplayName("grows the target with jitter and never goes below jitterBufferTarget")
    void adapts() {
        var buffer = opus(AudioPlayoutConfig.defaults());
        // seed: the jitter thresholds asserted below hold for this arrival pattern, not for every one
        var random = new java.util.Random(3550);
        for (var i = 0; i < 100; i++) {
            buffer.insert(frame(i, i == 0), now.get() + random.nextInt(60) * 1_000_000L);
            now.addAndGet(FRAME_NANOS);
            buffer.poll();
        }
        var jittered = buffer.targetDelay();
        assertTrue(jittered.toMillis() >= 40, "target " + jittered);
        assertTrue(buffer.statistics().jitter().toMillis() > 5);
        buffer.setJitterBufferTarget(Duration.ofMillis(500));
        assertEquals(Duration.ofMillis(500), buffer.targetDelay());
        buffer.clearJitterBufferTarget();
        assertEquals(jittered, buffer.targetDelay());
        assertThrows(IllegalArgumentException.class,
                () -> buffer.setJitterBufferTarget(Duration.ofMillis(4001)));
    }

    @Test
    @DisplayName("skips frames when the buffer holds far more than the target")
    void accelerates() {
        var buffer = opus(AudioPlayoutConfig.defaults().withDelayRange(Duration.ofMillis(20), Duration.ofSeconds(1)));
        // The schedule starts at a 500 ms preferred delay, then the target falls back to 20 ms
        buffer.setJitterBufferTarget(Duration.ofMillis(500));
        buffer.insert(frame(0, true), now.get());
        buffer.clearJitterBufferTarget();
        var outcomes = new ArrayList<AudioPlayout>();
        for (var i = 1; i < 100; i++) {
            now.addAndGet(FRAME_NANOS);
            buffer.insert(frame(i, false), now.get());
            Optional<AudioPlayout> outcome;
            while ((outcome = buffer.poll()).isPresent()) {
                outcomes.add(outcome.get());
            }
        }
        outcomes.addAll(drain(buffer, 40));
        var frames = outcomes.stream().filter(AudioPlayout.Frame.class::isInstance).count();
        var removed = buffer.statistics().removedSamplesForAcceleration();
        assertTrue(removed >= 5 * 960, "removed " + removed);
        assertEquals(100 - removed / 960, frames);
        assertEquals(0, buffer.statistics().insertedSamplesForDeceleration());
    }

    @Test
    @DisplayName("stops after an outage longer than the maximum delay and drops malformed packets")
    void outage() {
        var buffer = opus(AudioPlayoutConfig.defaults().withDelayRange(Duration.ZERO, Duration.ofMillis(100)));
        buffer.insert(frame(0, true), now.get());
        var outcomes = drain(buffer, 20);
        assertEquals(1, outcomes.stream().filter(AudioPlayout.Frame.class::isInstance).count());
        assertTrue(outcomes.size() <= 7, "outcomes " + outcomes.size());
        buffer.insert(TestPackets.packet(111, false, 9, 0, ByteBuffer.allocate(0)), now.get());
        assertEquals(1, buffer.statistics().packetsDiscarded());
    }

    @Test
    @DisplayName("ends a next blocked in another thread with NoSuchElementException when the buffer closes")
    void closeEndsBlockedNext() throws InterruptedException {
        var buffer = AudioPlayoutBuffer.create(PayloadFormat.of(Codec.pcmu()), AudioPlayoutConfig.defaults());
        var failure = new java.util.concurrent.atomic.AtomicReference<Throwable>();
        var consumer = Thread.ofVirtual().start(() -> {
            try {
                buffer.next();
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        Thread.sleep(20);
        buffer.close();
        consumer.join(Duration.ofSeconds(5));
        assertTrue(failure.get() instanceof NoSuchElementException, "failure " + failure.get());
    }

    @Test
    @DisplayName("blocks in next until the playout instant on the system clock, and fails once closed")
    void blocking() throws InterruptedException {
        var buffer = AudioPlayoutBuffer.create(PayloadFormat.of(Codec.pcmu()),
                AudioPlayoutConfig.defaults().withDelayRange(Duration.ofMillis(30), Duration.ofSeconds(1)));
        var start = System.nanoTime();
        buffer.insert(TestPackets.packet(0, true, 1, 160, ByteBuffer.allocate(160)), start);
        var outcome = buffer.next();
        assertTrue(System.nanoTime() - start >= TimeUnit.MILLISECONDS.toNanos(25));
        assertEquals(Duration.ofMillis(20), assertInstanceOf(AudioPlayout.Frame.class, outcome).duration());
        buffer.close();
        assertThrows(NoSuchElementException.class, buffer::next);
        assertThrows(NoSuchElementException.class, () -> buffer.next(Duration.ZERO));
        assertThrows(NoSuchElementException.class, buffer::poll);
        assertThrows(IllegalArgumentException.class, () -> AudioPlayoutBuffer.create(PayloadFormat.of(Codec.vp8()),
                AudioPlayoutConfig.defaults()));
        assertFalse(AudioPlayoutConfig.defaults().jitterBufferTarget().isPresent());
    }

    @Test
    @DisplayName("rejects a maximum delay too long to count in nanoseconds when built, and plays with the longest one it accepts")
    void longestMaximumDelay() {
        assertThrows(IllegalArgumentException.class, () -> AudioPlayoutConfig.defaults()
                .withDelayRange(Duration.ZERO, java.time.temporal.ChronoUnit.FOREVER.getDuration()));
        var buffer = opus(AudioPlayoutConfig.defaults().withDelayRange(Duration.ofMillis(40), Duration.ofDays(1)));
        buffer.insert(frame(0, true), now.get());
        var outcomes = new ArrayList<AudioPlayout>();
        for (var i = 1; i <= 50; i++) {
            now.addAndGet(FRAME_NANOS);
            if (i % 10 != 0) {
                buffer.insert(frame(i, false), now.get());
            }
            buffer.poll().ifPresent(outcomes::add);
        }
        outcomes.addAll(drain(buffer, 5));
        assertFalse(outcomes.isEmpty());
        assertTrue(buffer.targetDelay().compareTo(Duration.ofMillis(40)) >= 0);
        assertTrue(buffer.targetDelay().compareTo(Duration.ofDays(1)) <= 0);
    }
}
