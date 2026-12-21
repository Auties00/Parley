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
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers what [AudioPlayoutBuffer] does with a [PlayoutDelayPolicy]'s answers on a manual clock, an Opus stream of
/// 20 ms packets: the adaptation spacing, a decision the buffer cannot act on, a null decision, and a redundancy
/// lookahead the buffer asks only for a missing frame whose successor it holds.
@DisplayName("playout delay policies and lookaheads in the buffer")
class PlayoutDelayPolicyTest {
    private static final long MS = 1_000_000L;

    private final AtomicLong now = new AtomicLong(1_000_000_000L);
    private final MonotonicClock clock = now::get;

    /// A policy with a fixed target that answers every decision with `answer` and counts the decisions.
    private static final class Answering implements CustomPlayoutDelayPolicy {
        final Decision answer;
        final int spacing;
        int decisions;

        Answering(Decision answer, int spacing) {
            this.answer = answer;
            this.spacing = spacing;
        }

        @Override
        public void onPacket(long transitNanos, long arrivalNanos, boolean marker) {
        }

        @Override
        public long targetDelayNanos() {
            return 40 * MS;
        }

        @Override
        public Decision decide(long bufferedNanos, long targetNanos, long frameNanos) {
            decisions++;
            return answer;
        }

        @Override
        public int adaptationSpacing() {
            return spacing;
        }
    }

    private AudioPlayoutBuffer buffer(PlayoutDelayPolicy policy, FecLookahead lookahead) {
        return AudioPlayoutBuffer.create(OpusFormat.defaults(), AudioPlayoutConfig.defaults().withClock(clock)
                .withDelayPolicy(_ -> policy).withFecLookahead(lookahead));
    }

    private static RtpPacket frame(int index) {
        return TestPackets.packet(111, index == 0, index & 0xFFFF, index * 960L,
                ByteBuffer.wrap(new byte[]{(byte) 0xF8, (byte) index, 1, 2}));
    }

    /// Feeds frames `from` to `to` one per 20 ms, skipping the `lost` ones, and collects the outcomes.
    private List<AudioPlayout> run(AudioPlayoutBuffer buffer, int from, int to, int... lost) {
        var outcomes = new ArrayList<AudioPlayout>();
        for (var index = from; index < to; index++) {
            var skipped = false;
            for (var value : lost) {
                skipped |= value == index;
            }
            if (!skipped) {
                buffer.insert(frame(index), now.get());
            }
            for (var ms = 0; ms < 20; ms++) {
                now.addAndGet(MS);
                Optional<AudioPlayout> outcome;
                while ((outcome = buffer.poll()).isPresent()) {
                    outcomes.add(outcome.get());
                }
            }
        }
        return outcomes;
    }

    @Test
    @DisplayName("asks for a decision only once the policy's spacing of frames played since the last adaptation")
    void spacing() {
        var policy = new Answering(PlayoutDelayPolicy.Decision.DECELERATE, 5);
        var outcomes = run(buffer(policy, FecLookahead.NONE), 0, 60);
        // The schedule starts ready to adapt, so the first outcome is a deceleration; then every adaptation waits
        // for five frames
        assertInstanceOf(AudioPlayout.Missing.class, outcomes.getFirst());
        var frames = 0;
        var adaptations = 0;
        for (var outcome : outcomes.subList(1, outcomes.size())) {
            if (outcome instanceof AudioPlayout.Missing) {
                assertEquals(5, frames, "frames between two adaptations");
                frames = 0;
                adaptations++;
            } else {
                frames++;
            }
        }
        assertTrue(adaptations >= 5, "adapted " + adaptations + " times");
        assertEquals(adaptations + 1, policy.decisions);
    }

    @Test
    @DisplayName("plays the frame for a decision it cannot act on, or a null decision")
    void unusable() {
        var accelerating = new Answering(PlayoutDelayPolicy.Decision.ACCELERATE, 1);
        var buffer = buffer(accelerating, FecLookahead.NONE);
        // One frame is buffered at each instant: there is nothing to skip to
        buffer.insert(frame(0), now.get());
        now.addAndGet(40 * MS);
        assertInstanceOf(AudioPlayout.Frame.class, buffer.poll().orElseThrow());
        assertEquals(0, buffer.statistics().removedSamplesForAcceleration());

        // A null decision plays the frame
        var unknown = new Answering(null, 1);
        var outcomes = run(buffer(unknown, FecLookahead.NONE), 0, 30);
        assertTrue(unknown.decisions > 20);
        assertTrue(outcomes.stream().allMatch(AudioPlayout.Frame.class::isInstance), "every frame played");
    }

    @Test
    @DisplayName("asks the lookahead only for a missing frame whose successor is buffered")
    void lookaheadAsked() {
        var asked = new AtomicInteger();
        FecLookahead counting = (frame, offset, length) -> {
            asked.incrementAndGet();
            assertEquals((byte) 0xF8, frame.get(offset), "the lookahead reads the successor's bytes");
            return 960;
        };
        var buffer = buffer(new Answering(PlayoutDelayPolicy.Decision.PLAY, 1), counting);
        var outcomes = run(buffer, 0, 40, 10, 25);
        assertEquals(2, asked.get());
        var missing = outcomes.stream().filter(AudioPlayout.Missing.class::isInstance)
                .map(AudioPlayout.Missing.class::cast).toList();
        assertEquals(2, missing.size());
        assertEquals(11 * 960L, missing.get(0).lookahead().orElseThrow().rtpTimestamp());
        assertEquals(26 * 960L, missing.get(1).lookahead().orElseThrow().rtpTimestamp());
        assertEquals(2 * 960L, buffer.statistics().concealedSamples(), "lookaheads still count as concealed");
    }

    @Test
    @DisplayName("turns the lookahead on and off at runtime")
    void lookaheadReconfigured() {
        FecLookahead always = (frame, offset, length) -> 960;
        var buffer = buffer(new Answering(PlayoutDelayPolicy.Decision.PLAY, 1), FecLookahead.NONE);
        var first = run(buffer, 0, 20, 10).stream().filter(AudioPlayout.Missing.class::isInstance)
                .map(AudioPlayout.Missing.class::cast).toList();
        assertTrue(first.getFirst().lookahead().isEmpty());
        buffer.reconfigure(config -> config.withFecLookahead(always));
        var second = run(buffer, 20, 40, 30).stream().filter(AudioPlayout.Missing.class::isInstance)
                .map(AudioPlayout.Missing.class::cast).toList();
        assertTrue(second.getFirst().lookahead().isPresent());
    }

    @Test
    @DisplayName("refuses to change a fixed setting")
    void fixedSettings() {
        var buffer = buffer(new Answering(PlayoutDelayPolicy.Decision.PLAY, 1), FecLookahead.NONE);
        var before = buffer.config();
        assertThrows(IllegalArgumentException.class, () -> buffer.reconfigure(config ->
                new AudioPlayoutConfig(config.clock(), config.minimumDelay(), config.maximumDelay(),
                        config.jitterBufferTarget(), Duration.ofMillis(60), config.maxPackets(), config.depacketizer(),
                        config.delayPolicy(), config.fecLookahead())));
        assertThrows(IllegalArgumentException.class, () -> buffer.reconfigure(config ->
                config.withDepacketizer(config.depacketizer().withAbsCaptureTimeExtensionId(3))));
        assertEquals(before, buffer.config());
    }
}
