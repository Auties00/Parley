package com.github.auties00.parley.jitter;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.payload.TestPackets;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// [FeedbackSink] promises an implementation one call at a time per assembler, although the receiving thread's
/// [VideoFrameAssembler#insert] (a NACK for the gap a packet reveals) and the decoding thread's
/// [VideoFrameAssembler#next()] (a NACK retry, a key frame request after a give-up) both decide feedback.
@DisplayName("the feedback of one assembler")
class ConcurrentFeedbackCallsTest {
    @Test
    @DisplayName("reaches its sink one call at a time")
    void oneAtATime() throws Exception {
        var inFlight = new AtomicInteger();
        var overlaps = new AtomicInteger();
        var calls = new AtomicInteger();
        var sink = new FeedbackSink() {
            private void enter() {
                calls.incrementAndGet();
                if (inFlight.incrementAndGet() > 1) {
                    overlaps.incrementAndGet();
                }
                try {
                    // Sending RTCP takes a moment, as the sink is allowed to block briefly
                    Thread.sleep(1);
                } catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                } finally {
                    inFlight.decrementAndGet();
                }
            }

            @Override
            public void requestKeyFrame() {
                enter();
            }

            @Override
            public void requestRetransmission(List<Integer> sequences) {
                enter();
            }
        };
        // A 5 ms round trip, so a NACK is retried every 5 ms by the decoding thread's timers
        var config = VideoAssemblerConfig.defaults().withWaitRange(Duration.ofMillis(20), Duration.ofMillis(40));
        var assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()), config, sink);
        assembler.updateRtt(Duration.ofMillis(5));
        var done = new AtomicBoolean();
        var consumer = Thread.ofPlatform().start(() -> {
            while (!done.get()) {
                try {
                    assembler.next(Duration.ofMillis(5));
                } catch (InterruptedException exception) {
                    return;
                }
            }
        });
        // Packets that each skip one sequence number: every insert NACKs a new gap on this thread, while the consumer
        // retries the earlier ones and asks for key frames once they are given up
        var deadline = System.nanoTime() + Duration.ofSeconds(3).toNanos();
        var sequence = 0;
        while (System.nanoTime() < deadline && overlaps.get() == 0) {
            var payload = new byte[30];
            assembler.insert(TestPackets.packet(96, false, sequence & 0xFFFF, sequence * 90L,
                    ByteBuffer.wrap(payload)), System.nanoTime());
            sequence += 2;
            Thread.sleep(0, 200_000);
        }
        done.set(true);
        consumer.join();
        assertTrue(calls.get() > 1, "only " + calls.get() + " feedback calls; " + assembler.statistics());
        assembler.close();
        assertEquals(0, overlaps.get(), "a sink call overlapped another of the same assembler, after " + calls.get()
                + " calls");
    }
}
