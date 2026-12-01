package com.github.auties00.parley.peer;

import com.github.auties00.parley.jitter.AudioPlayout;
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
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers a sink, standing in for a receive transform, that calls back into the playout of its own stream (reading
/// the statistics, setting the jitter buffer target) while the receive thread switches payload type or a
/// renegotiation retargets the stream: neither side may wait for the other. The sink of the first frame waits until
/// the racing thread finished or blocked, so the interleaving that deadlocked is forced on every run.
@DisplayName("playout sinks that call back into their stream")
class PlayoutReentrancyTest {
    private static final Codec CN = Codec.of("audio/CN", 8000);

    private static RtpPacket audio(int payloadType, int sequence, long timestamp, int size) throws Exception {
        var buffer = ByteBuffer.allocate(12 + size);
        buffer.put((byte) 0x80).put((byte) payloadType).putShort((short) sequence).putInt((int) timestamp)
                .putInt(0x01020304);
        return RtpPacket.parse(buffer.position(12 + size).flip());
    }

    // A VP8 packet carrying a whole 640x480 key frame
    private static RtpPacket video(int payloadType, int sequence) throws Exception {
        var buffer = ByteBuffer.allocate(23);
        buffer.put((byte) 0x80).put((byte) (0x80 | payloadType)).putShort((short) sequence)
                .putInt(sequence * 3000).putInt(0x01020304).put((byte) 0x10)
                .put(new byte[]{0x10, 0x02, 0x00, (byte) 0x9d, 0x01, 0x2a, (byte) 0x80, 0x02, (byte) 0xe0, 0x01});
        return RtpPacket.parse(buffer.flip());
    }

    @FunctionalInterface
    private interface ThrowingRunnable {
        void run() throws Exception;
    }

    private static final class Race {
        final CountDownLatch inSink = new CountDownLatch(1);
        final CountDownLatch proceed = new CountDownLatch(1);
        final CountDownLatch calledBack = new CountDownLatch(1);
        final AtomicBoolean fired = new AtomicBoolean();

        void onFirst(Runnable callback) {
            if (!fired.compareAndSet(false, true)) {
                return;
            }
            inSink.countDown();
            try {
                proceed.await();
            } catch (InterruptedException exception) {
                return;
            }
            callback.run();
            calledBack.countDown();
        }

        void run(ThrowingRunnable racer) throws Exception {
            assertTrue(inSink.await(5, TimeUnit.SECONDS), "no frame reached the sink");
            var failure = new AtomicReference<Throwable>();
            var thread = Thread.ofPlatform().name("racer").daemon().start(() -> {
                try {
                    racer.run();
                } catch (Throwable throwable) {
                    failure.set(throwable);
                }
            });
            var deadline = System.nanoTime() + Duration.ofSeconds(2).toNanos();
            while (thread.isAlive() && thread.getState() != Thread.State.BLOCKED && System.nanoTime() < deadline) {
                Thread.sleep(1);
            }
            proceed.countDown();
            thread.join(Duration.ofSeconds(5));
            assertFalse(thread.isAlive(), "the racing thread never returned");
            assertTrue(calledBack.await(5, TimeUnit.SECONDS), "the sink's call into its stream never returned");
            if (failure.get() != null) {
                throw new AssertionError(failure.get());
            }
        }
    }

    // A deadlocked stream also blocks its close, which must fail the test rather than hang the run
    private static void closeWithin(Runnable close) throws InterruptedException {
        var thread = Thread.ofPlatform().daemon().start(close);
        assertTrue(thread.join(Duration.ofSeconds(5)), "the stream never closed");
    }

    private static AudioPlayouts audioPlayouts(Race race, AtomicBoolean running) {
        var config = AudioPlayoutConfig.defaults().withDelayRange(Duration.ofMillis(40), Duration.ofSeconds(1));
        var self = new AtomicReference<AudioPlayouts>();
        var playouts = new AudioPlayouts(Map.of(0, Codec.pcmu(), 13, CN), 0, Optional.empty(),
                codec -> AudioPlayoutBuffer.create(PayloadFormat.of(codec), config),
                loop -> Thread.ofVirtual().start(loop), _ -> {
                }, outcome -> {
                    if (outcome instanceof AudioPlayout.Frame) {
                        race.onFirst(() -> {
                            self.get().statistics();
                            self.get().setJitterBufferTarget(Optional.of(Duration.ofMillis(100)));
                        });
                    }
                }, running::get, Map.of(), _ -> {
                });
        self.set(playouts);
        return playouts;
    }

    private static int feedUntilPlayed(AudioPlayouts playouts, Race race) throws Exception {
        var sequence = 0;
        while (race.inSink.getCount() > 0 && sequence < 100) {
            playouts.insert(audio(0, sequence, sequence * 160L, 160), System.nanoTime());
            sequence++;
            Thread.sleep(20);
        }
        return sequence;
    }

    @Test
    @DisplayName("an audio sink reading its stats while the sender switches to comfort noise does not deadlock")
    void audioPayloadSwitch() throws Exception {
        var race = new Race();
        var running = new AtomicBoolean(true);
        var playouts = audioPlayouts(race, running);
        try {
            var sequence = feedUntilPlayed(playouts, race);
            race.run(() -> playouts.insert(audio(13, sequence, sequence * 160L, 1), System.nanoTime()));
        } finally {
            running.set(false);
            closeWithin(playouts::close);
        }
    }

    @Test
    @DisplayName("an audio sink reading its stats while a renegotiation retargets the stream does not deadlock")
    void audioRetarget() throws Exception {
        var race = new Race();
        var running = new AtomicBoolean(true);
        var playouts = audioPlayouts(race, running);
        try {
            feedUntilPlayed(playouts, race);
            race.run(() -> playouts.retarget(Map.of(0, Codec.pcmu(), 13, CN), 0, Map.of()));
        } finally {
            running.set(false);
            closeWithin(playouts::close);
        }
    }

    @Test
    @DisplayName("a video sink reading its stats while the sender switches payload type does not deadlock")
    void videoPayloadSwitch() throws Exception {
        var race = new Race();
        var running = new AtomicBoolean(true);
        var self = new AtomicReference<VideoAssemblers>();
        var assemblers = new VideoAssemblers(Map.of(96, Codec.vp8(), 97, Codec.vp8()), 96,
                codec -> VideoFrameAssembler.create(PayloadFormat.of(codec), VideoAssemblerConfig.defaults(),
                        FeedbackSink.NONE),
                loop -> Thread.ofVirtual().start(loop), _ -> {
                }, _ -> race.onFirst(() -> {
                    self.get().statistics();
                    self.get().setJitterBufferTarget(Optional.of(Duration.ofMillis(100)));
                }), running::get);
        self.set(assemblers);
        try {
            assemblers.insert(video(96, 1), System.nanoTime());
            race.run(() -> assemblers.insert(video(97, 2), System.nanoTime()));
        } finally {
            running.set(false);
            closeWithin(assemblers::close);
        }
    }
}
