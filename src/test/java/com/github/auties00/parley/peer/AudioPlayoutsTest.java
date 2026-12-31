package com.github.auties00.parley.peer;

import com.github.auties00.parley.jitter.AudioPlayout;
import com.github.auties00.parley.jitter.AudioPlayoutBuffer;
import com.github.auties00.parley.jitter.AudioPlayoutConfig;
import com.github.auties00.parley.jitter.AudioPlayoutStatistics;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.invoke.LambdaMetafactory;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the audio buffers of one receive stream on the system clock: a sender alternating its speech codec with
/// RFC 3389 comfort noise, and the jitter buffer target of buffers created later.
@DisplayName("audio playouts of a receive stream")
class AudioPlayoutsTest {
    private static final Codec CN = Codec.of("audio/CN", 8000);

    /// {@return a packet of `payloadType` with `size` payload bytes at RTP timestamp `timestamp`}
    private static RtpPacket packet(int payloadType, int sequence, long timestamp, boolean marker, int size)
            throws Exception {
        var buffer = ByteBuffer.allocate(12 + size);
        buffer.put((byte) 0x80).put((byte) ((marker ? 0x80 : 0) | payloadType)).putShort((short) sequence)
                .putInt((int) timestamp).putInt(0x01020304);
        return RtpPacket.parse(buffer.position(12 + size).flip());
    }

    /// {@return `track::deliverTone` as the peer connection hands it to the playouts it creates: a method reference
    /// whose class belongs to Parley's main code, like the one the connection writes}
    ///
    /// A method reference written here would be a class of the tests, which the lock-order checker rightly takes for
    /// an application listener. This one is defined through a lookup on `RemoteTrack`, so its class has that class's
    /// code source; like the connection's, it only publishes to the track's event source, whose listeners run on
    /// threads of their own.
    @SuppressWarnings("unchecked")
    private static Consumer<RemoteTrackEvent.ToneReceived> toneSink(RemoteTrack track) {
        try {
            var lookup = MethodHandles.privateLookupIn(RemoteTrack.class, MethodHandles.lookup());
            var tone = MethodType.methodType(void.class, RemoteTrackEvent.ToneReceived.class);
            var site = LambdaMetafactory.metafactory(lookup, "accept",
                    MethodType.methodType(Consumer.class, RemoteTrack.class),
                    MethodType.methodType(void.class, Object.class),
                    lookup.findVirtual(RemoteTrack.class, "deliverTone", tone), tone);
            return (Consumer<RemoteTrackEvent.ToneReceived>) site.getTarget().invoke(track);
        } catch (Throwable failure) {
            throw new AssertionError("cannot create the tone sink of a remote track", failure);
        }
    }

    /// The stream under test, with counters of what it created; its tones go to a remote track, as a peer
    /// connection's do, and are read from the track's events.
    private static final class Stream implements AutoCloseable {
        final AtomicInteger buffers = new AtomicInteger();
        final AtomicInteger threads = new AtomicInteger();
        final List<AudioPlayout> played = new CopyOnWriteArrayList<>();
        final List<RemoteTrackEvent.ToneReceived> tones = new CopyOnWriteArrayList<>();
        final AtomicBoolean running = new AtomicBoolean(true);
        final RemoteTrack track = new RemoteTrack("tones", MediaKind.AUDIO, RemoteTrackMode.JITTER_BUFFERED,
                Thread.ofVirtual().factory(), () -> {
        });
        final AudioPlayouts playouts;

        Stream(Optional<Duration> target) {
            track.addListener(event -> {
                if (event instanceof RemoteTrackEvent.ToneReceived tone) {
                    tones.add(tone);
                }
            });
            var config = AudioPlayoutConfig.defaults().withDelayRange(Duration.ofMillis(40), Duration.ofSeconds(1));
            playouts = new AudioPlayouts(Map.of(0, Codec.pcmu(), 13, CN), 0, target, codec -> {
                buffers.incrementAndGet();
                return AudioPlayoutBuffer.create(PayloadFormat.of(codec), config);
            }, loop -> {
                threads.incrementAndGet();
                Thread.ofVirtual().start(loop);
            }, buffer -> {
            }, played::add, running::get, Map.of(101, 8000), toneSink(track));
        }

        @Override
        public void close() {
            running.set(false);
            playouts.close();
            track.end();
        }
    }

    @Test
    @DisplayName("reports a tone whose end packets are all lost within three packet intervals, once")
    void lostToneEnd() throws Exception {
        com.github.auties00.parley.it.RealtimeTimer.assumeRealtime();
        try (var stream = new Stream(Optional.empty())) {
            // '#' at 8 kHz: updates every 50 ms, then the three end copies are lost
            for (var i = 1; i <= 4; i++) {
                stream.playouts.insert(event(i, 8000, 11, false, 400 * i), System.nanoTime());
                Thread.sleep(50);
            }
            var deadline = System.nanoTime() + Duration.ofSeconds(2).toNanos();
            while (stream.tones.isEmpty() && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertEquals(1, stream.tones.size(), "tones " + stream.tones);
            assertEquals('#', stream.tones.getFirst().tone());
            assertEquals(Duration.ofMillis(200), stream.tones.getFirst().duration());
            // An end copy that arrives after the tone was given up is not a second tone
            stream.playouts.insert(event(5, 8000, 11, true, 1600), System.nanoTime());
            Thread.sleep(300);
            assertEquals(1, stream.tones.size(), "tones " + stream.tones);
        }
    }

    @Test
    @DisplayName("creates no buffer for a payload type a renegotiation dropped while its packet was in flight")
    void insertRacingRetarget() throws Exception {
        try (var stream = new Stream(Optional.empty())) {
            var playouts = stream.playouts;
            Thread inserter;
            synchronized (playouts) {
                inserter = Thread.ofPlatform().start(() -> {
                    try {
                        playouts.insert(packet(13, 1, 160, true, 1), System.nanoTime());
                    } catch (Exception exception) {
                        throw new IllegalStateException(exception);
                    }
                });
                var deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos();
                while (inserter.getState() != Thread.State.BLOCKED && System.nanoTime() < deadline) {
                    Thread.sleep(1);
                }
                assertEquals(Thread.State.BLOCKED, inserter.getState(), "the packet waits for the monitor");
                playouts.retarget(Map.of(0, Codec.pcmu()), 0, Map.of(101, 8000));
            }
            inserter.join();
            assertEquals(1, playouts.all().size(), "only the buffer of PCMU, still negotiated, exists");
            assertEquals(1, stream.buffers.get(), "no buffer was created for comfort noise");
            assertEquals(1, playouts.packetsDiscarded());
        }
    }

    /// {@return a telephone-event packet of payload type 101 carrying one block}
    private static RtpPacket event(int sequence, long timestamp, int code, boolean end, int duration)
            throws Exception {
        var buffer = ByteBuffer.allocate(16);
        buffer.put((byte) 0x80).put((byte) 101).putShort((short) sequence).putInt((int) timestamp)
                .putInt(0x01020304).put((byte) code).put((byte) ((end ? 0x80 : 0) | 10)).putShort((short) duration);
        return RtpPacket.parse(buffer.flip());
    }

    @Test
    @DisplayName("publishes a buffer only once its playout thread started, and retries a refused one after the backoff")
    void refusedThread() throws Exception {
        var config = AudioPlayoutConfig.defaults().withDelayRange(Duration.ofMillis(40), Duration.ofSeconds(1));
        var refuse = new AtomicBoolean();
        var running = new AtomicBoolean(true);
        var created = new CopyOnWriteArrayList<AudioPlayoutBuffer>();
        var joined = new CopyOnWriteArrayList<AudioPlayoutBuffer>();
        var playouts = new AudioPlayouts(Map.of(0, Codec.pcmu(), 13, CN), 0, Optional.empty(), codec -> {
            var buffer = AudioPlayoutBuffer.create(PayloadFormat.of(codec), config);
            created.add(buffer);
            return buffer;
        }, loop -> {
            if (refuse.get()) {
                throw new IllegalStateException("refused");
            }
            Thread.ofVirtual().start(loop);
        }, joined::add, played -> {
        }, running::get, Map.of(), tone -> {
        });
        try {
            assertEquals(1, joined.size());
            refuse.set(true);
            var refusedAt = System.nanoTime();
            playouts.insert(packet(13, 1, 160, false, 1), refusedAt);
            assertEquals(1, joined.size(), "a buffer without a thread never joins the group");
            assertEquals(1, playouts.all().size(), "nor is it published");
            assertEquals(1, playouts.packetsDiscarded(), "the packet is discarded, not thrown into the receive path");
            refuse.set(false);
            playouts.insert(packet(13, 2, 320, false, 1), refusedAt + 1);
            assertEquals(2, created.size(), "no buffer is tried again within the backoff");
            assertEquals(2, playouts.packetsDiscarded());
            playouts.insert(packet(13, 3, 480, false, 1),
                    refusedAt + AudioPlayouts.REFUSAL_BACKOFF.toNanos());
            assertEquals(2, joined.size(), "a packet after the backoff starts a new buffer");
            assertEquals(3, created.size());
            assertEquals(List.of(created.get(0), created.get(2)), List.copyOf(joined));
        } finally {
            running.set(false);
            playouts.close();
        }
    }

    @Test
    @DisplayName("plays the end of a talkspurt and reuses the buffers when the sender alternates speech and comfort noise")
    void comfortNoise() throws Exception {
        try (var stream = new Stream(Optional.empty())) {
            var sequence = 0;
            var timestamp = 0L;
            var start = System.nanoTime();
            // Each 20 ms slot: five of speech, one comfort noise update, then four silent slots
            for (var slot = 0; slot < 100; slot++) {
                var phase = slot % 10;
                if (phase < 5) {
                    stream.playouts.insert(packet(0, sequence++, timestamp, phase == 0, 160), System.nanoTime());
                } else if (phase == 5) {
                    stream.playouts.insert(packet(13, sequence++, timestamp, false, 1), System.nanoTime());
                }
                timestamp += 160;
                // Paced against the start, so overrunning sleeps do not drift the sender's clock from its RTP clock
                var next = start + (slot + 1) * Duration.ofMillis(20).toNanos();
                Thread.sleep(Duration.ofNanos(Math.max(0, next - System.nanoTime())));
            }
            // A stall of the sending loop on a loaded host raises the adaptive target, up to its 1 s maximum, which
            // holds the last talkspurt back as long: wait for it rather than for a fixed time
            var deadline = System.nanoTime() + Duration.ofSeconds(3).toNanos();
            var speech = speechPlayed(stream);
            while (speech < 50 && System.nanoTime() < deadline) {
                Thread.sleep(20);
                speech = speechPlayed(stream);
            }
            assertEquals(2, stream.buffers.get(), "one buffer per payload type");
            assertEquals(2, stream.threads.get(), "one playout loop per payload type");
            assertTrue(speech >= 45, "speech frames played: " + speech + " of 50; " + stream.playouts.all().stream()
                    .map(AudioPlayoutBuffer::statistics).toList());
        }
    }

    /// {@return the speech frames the stream played so far}
    private static long speechPlayed(Stream stream) {
        return stream.played.stream().filter(outcome -> outcome instanceof AudioPlayout.Frame frame
                && frame.frame().data().remaining() == 160).count();
    }

    @Test
    @DisplayName("gives a buffer created after setJitterBufferTarget the new target")
    void targetOfLaterBuffers() throws Exception {
        try (var stream = new Stream(Optional.empty())) {
            stream.playouts.setJitterBufferTarget(Optional.of(Duration.ofMillis(300)));
            stream.playouts.insert(packet(13, 1, 0, true, 1), System.nanoTime());
            for (var buffer : stream.playouts.all()) {
                assertTrue(buffer.targetDelay().compareTo(Duration.ofMillis(300)) >= 0,
                        "target delay " + buffer.targetDelay());
            }
            assertEquals(2, stream.playouts.all().size());
        }
    }

    @Test
    @DisplayName("delivers one outcome at a time and no frame of the old codec once the new codec plays")
    void singleTimeline() throws Exception {
        var config = AudioPlayoutConfig.defaults().withDelayRange(Duration.ofMillis(100), Duration.ofSeconds(1));
        var running = new AtomicBoolean(true);
        var inFlight = new AtomicInteger();
        var overlaps = new AtomicInteger();
        var played = new CopyOnWriteArrayList<AudioPlayout>();
        var playouts = new AudioPlayouts(Map.of(0, Codec.pcmu(), 13, CN), 0, Optional.empty(),
                codec -> AudioPlayoutBuffer.create(PayloadFormat.of(codec), config),
                loop -> Thread.ofVirtual().start(loop), buffer -> {
        }, outcome -> {
            if (inFlight.incrementAndGet() > 1) {
                overlaps.incrementAndGet();
            }
            try {
                Thread.sleep(2);
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
            }
            played.add(outcome);
            inFlight.decrementAndGet();
        }, running::get, Map.of(), tone -> {
        });
        try {
            var now = System.nanoTime();
            for (var index = 0; index < 20; index++) {
                playouts.insert(packet(0, index, index * 160L, index == 0, 160), now);
            }
            for (var index = 0; index < 20; index++) {
                playouts.insert(packet(13, 20 + index, (20 + index) * 160L, false, 1), now);
            }
            Thread.sleep(800);
        } finally {
            running.set(false);
            playouts.close();
        }
        assertEquals(0, overlaps.get(), "the sink is never called concurrently");
        var frames = played.stream().filter(outcome -> outcome instanceof AudioPlayout.Frame)
                .map(outcome -> ((AudioPlayout.Frame) outcome).frame().data().remaining()).toList();
        var firstNew = frames.indexOf(1);
        assertTrue(firstNew >= 0, "the new codec played: " + frames);
        assertTrue(frames.subList(firstNew, frames.size()).stream().allMatch(size -> size == 1),
                "no speech frame after the first comfort noise frame: " + frames);
    }

    @Test
    @DisplayName("plays the whole talkspurt the old codec held even when the new codec's buffer has a shorter delay")
    void drainBeforeShorterTarget() throws Exception {
        var slow = AudioPlayoutConfig.defaults().withDelayRange(Duration.ofMillis(300), Duration.ofSeconds(1));
        var fast = AudioPlayoutConfig.defaults().withDelayRange(Duration.ZERO, Duration.ofSeconds(1));
        var running = new AtomicBoolean(true);
        var played = new CopyOnWriteArrayList<AudioPlayout>();
        var playouts = new AudioPlayouts(Map.of(0, Codec.pcmu(), 13, CN), 0, Optional.empty(),
                codec -> AudioPlayoutBuffer.create(PayloadFormat.of(codec), codec.equals(CN) ? fast : slow),
                loop -> Thread.ofVirtual().start(loop), buffer -> {
        }, played::add, running::get, Map.of(), tone -> {
        });
        AudioPlayoutStatistics statistics;
        try {
            var start = System.nanoTime();
            for (var index = 0; index < 10; index++) {
                playouts.insert(packet(0, index, index * 160L, index == 0, 160), System.nanoTime());
                Thread.sleep(Duration.ofNanos(Math.max(0, start + (index + 1) * 20_000_000L - System.nanoTime())));
            }
            // The comfort noise buffer would play this at once, while the speech buffer still holds about 300 ms
            playouts.insert(packet(13, 10, 10 * 160L, false, 1), System.nanoTime());
            var deadline = System.nanoTime() + Duration.ofSeconds(3).toNanos();
            while (sizes(played).indexOf(1) < 0 && System.nanoTime() < deadline) {
                Thread.sleep(20);
            }
            statistics = playouts.statistics();
        } finally {
            running.set(false);
            playouts.close();
        }
        // Only the comfort noise frame held back after its buffer handed it out adds playout delay; the time every
        // frame spent in its buffer is jitter buffer delay, never counted twice
        assertTrue(statistics.totalPlayoutDelay().isPositive(), "the held frame's delay: " + statistics);
        assertTrue(statistics.totalPlayoutDelay().compareTo(statistics.jitterBufferDelay()) < 0,
                "no jitter buffer time in the playout delay: " + statistics);
        var frames = sizes(played);
        var firstNew = frames.indexOf(1);
        assertTrue(firstNew >= 0, "the new codec played: " + frames);
        assertEquals(10, frames.subList(0, firstNew).stream().filter(size -> size == 160).count(),
                "every speech frame plays before comfort noise: " + frames);
        assertTrue(frames.subList(firstNew, frames.size()).stream().allMatch(size -> size == 1),
                "no speech frame after the first comfort noise frame: " + frames);
    }

    /// {@return the payload sizes of the frames played, in order}
    private static List<Integer> sizes(List<AudioPlayout> played) {
        return played.stream().filter(outcome -> outcome instanceof AudioPlayout.Frame)
                .map(outcome -> ((AudioPlayout.Frame) outcome).frame().data().remaining()).toList();
    }
}
