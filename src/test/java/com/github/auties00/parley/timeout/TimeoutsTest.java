package com.github.auties00.parley.timeout;

import com.github.auties00.parley.event.EventSource;
import com.github.auties00.parley.jitter.AudioPlayoutBuffer;
import com.github.auties00.parley.jitter.AudioPlayoutConfig;
import com.github.auties00.parley.jitter.FeedbackSink;
import com.github.auties00.parley.jitter.VideoAssemblerConfig;
import com.github.auties00.parley.jitter.VideoFrameAssembler;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.payload.OpusFormat;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.peer.LocalTrack;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.time.Duration;
import java.time.temporal.ChronoUnit;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The timeouts of the blocking calls: a negative one is zero, and one too long for nanoseconds, or long enough to
/// overflow a deadline, waits until interrupted instead of throwing or returning at once.
@DisplayName("timeouts")
class TimeoutsTest {
    /// A blocking call under test.
    @FunctionalInterface
    interface Wait {
        void await(Duration timeout) throws Exception;
    }

    static Stream<Arguments> waits() {
        var track = LocalTrack.video("cam");
        var playout = AudioPlayoutBuffer.create(OpusFormat.defaults(), AudioPlayoutConfig.defaults());
        var assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()), VideoAssemblerConfig.defaults(),
                FeedbackSink.NONE);
        var events = new EventSource<String>().open();
        return Stream.of(
                Arguments.of("LocalTrack.awaitKeyFrameRequest", (Wait) track::awaitKeyFrameRequest),
                Arguments.of("AudioPlayoutBuffer.next", (Wait) playout::next),
                Arguments.of("VideoFrameAssembler.next", (Wait) assembler::next),
                Arguments.of("EventStream.next", (Wait) events::next));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("waits")
    @DisplayName("waits without bound for a timeout beyond the nanosecond range")
    void unbounded(String name, Wait wait) throws InterruptedException {
        for (var timeout : new Duration[]{Duration.ofSeconds(Long.MAX_VALUE), ChronoUnit.FOREVER.getDuration(),
                Duration.ofNanos(Long.MAX_VALUE)}) {
            var failure = new AtomicReference<Throwable>();
            var thread = Thread.ofVirtual().start(() -> {
                try {
                    wait.await(timeout);
                    failure.set(new AssertionError(name + " returned at once for " + timeout));
                } catch (Throwable throwable) {
                    failure.set(throwable);
                }
            });
            assertTrue(!thread.join(Duration.ofMillis(200)), name + " returned within 200 ms for " + timeout
                    + ": " + failure.get());
            thread.interrupt();
            assertTrue(thread.join(Duration.ofSeconds(5)));
            assertInstanceOf(InterruptedException.class, failure.get(), name + " for " + timeout);
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("waits")
    @DisplayName("checks once and returns for a negative timeout")
    void negative(String name, Wait wait) throws Exception {
        var started = System.nanoTime();
        wait.await(Duration.ofSeconds(-5));
        assertTrue(System.nanoTime() - started < TimeUnit.SECONDS.toNanos(1), name);
    }

    @Test
    @DisplayName("converts to nanoseconds floored at zero and saturated, and deadlines that never wrap")
    void conversions() {
        assertEquals(0, Timeouts.nanos(Duration.ofMillis(-1)));
        assertEquals(1_000_000, Timeouts.nanos(Duration.ofMillis(1)));
        assertEquals(Timeouts.MAX_NANOS, Timeouts.nanos(Duration.ofSeconds(Long.MAX_VALUE)));
        assertEquals(Timeouts.MAX_NANOS, Timeouts.nanos(Duration.ofNanos(Long.MAX_VALUE)));
        assertEquals(Long.MAX_VALUE, Timeouts.deadline(Long.MAX_VALUE - 10, Duration.ofSeconds(1)));
        assertEquals(15, Timeouts.deadline(5, Duration.ofNanos(10)));
    }
}
