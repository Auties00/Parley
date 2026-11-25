package com.github.auties00.parley.jitter;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.OpusFormat;
import com.github.auties00.parley.payload.TestPackets;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Once an outage longer than the maximum delay has stopped the playout schedule, a packet from before the outage
/// (a duplicate of a frame already played, or a frame lost before the outage) is counted and dropped, as
/// [AudioPlayoutBuffer#insert(RtpPacket, long)] documents, rather than starting a new schedule at its old timestamp.
@DisplayName("a packet from before an audio outage, arriving after it")
class AudioDuplicateReplayedAfterOutageTest {
    /// {@return a 20 ms Opus packet whose second payload byte names its frame}
    private static RtpPacket frame(int index) {
        return TestPackets.packet(111, index == 0, (7000 + index) & 0xFFFF, 90_000L + index * 960L,
                ByteBuffer.wrap(new byte[]{(byte) 0xF8, (byte) index, 1, 2, 3}));
    }

    /// Hands out every outcome due now, recording the frames played.
    private static void drain(AudioPlayoutBuffer buffer, List<Integer> played) {
        Optional<AudioPlayout> outcome;
        while ((outcome = buffer.poll()).isPresent()) {
            if (outcome.get() instanceof AudioPlayout.Frame(var frame, var duration)) {
                played.add((int) frame.data().get(frame.data().position() + 1));
            }
        }
    }

    @ParameterizedTest(name = "duplicate of frame {0}")
    @ValueSource(ints = {10, 40, 49})
    @DisplayName("is dropped, not played a second time")
    void dropped(int duplicated) {
        var now = new AtomicLong(1_000_000_000L);
        MonotonicClock clock = now::get;
        var buffer = AudioPlayoutBuffer.create(OpusFormat.defaults(), AudioPlayoutConfig.defaults().withClock(clock));
        var played = new ArrayList<Integer>();
        for (var index = 0; index < 50; index++) {
            buffer.insert(frame(index), now.get());
            for (var millis = 0; millis < 20; millis++) {
                drain(buffer, played);
                now.addAndGet(1_000_000L);
            }
        }
        // A three second outage: the buffer conceals up to its two second maximum delay, then stops its schedule
        for (var millis = 0; millis < 3_000; millis++) {
            drain(buffer, played);
            now.addAndGet(1_000_000L);
        }
        assertEquals(50, played.size(), "every frame played once before the outage");
        var discarded = buffer.statistics().packetsDiscarded();
        buffer.insert(frame(duplicated), now.get());
        for (var millis = 0; millis < 500; millis++) {
            drain(buffer, played);
            now.addAndGet(1_000_000L);
        }
        assertEquals(List.of(), played.subList(50, played.size()), "frames played again after the outage");
        assertEquals(discarded + 1, buffer.statistics().packetsDiscarded(), "the duplicate is counted as discarded");
    }

    @ParameterizedTest(name = "frame {0}, lost and arriving three seconds late")
    @ValueSource(ints = {20, 45})
    @DisplayName("is dropped as late when it was never played, not played seconds after its playout instant")
    void lateOriginal(int late) {
        var now = new AtomicLong(1_000_000_000L);
        MonotonicClock clock = now::get;
        var buffer = AudioPlayoutBuffer.create(OpusFormat.defaults(), AudioPlayoutConfig.defaults().withClock(clock));
        var played = new ArrayList<Integer>();
        for (var index = 0; index < 50; index++) {
            if (index != late) {
                buffer.insert(frame(index), now.get());
            }
            for (var millis = 0; millis < 20; millis++) {
                drain(buffer, played);
                now.addAndGet(1_000_000L);
            }
        }
        for (var millis = 0; millis < 3_000; millis++) {
            drain(buffer, played);
            now.addAndGet(1_000_000L);
        }
        assertEquals(49, played.size(), "every frame that arrived played once before the outage");
        var lateBefore = buffer.statistics().packetsLate();
        buffer.insert(frame(late), now.get());
        for (var millis = 0; millis < 500; millis++) {
            drain(buffer, played);
            now.addAndGet(1_000_000L);
        }
        assertEquals(List.of(), played.subList(49, played.size()), "a frame played seconds after its playout instant");
        assertEquals(lateBefore + 1, buffer.statistics().packetsLate(), "the packet is counted as late");
    }
}
