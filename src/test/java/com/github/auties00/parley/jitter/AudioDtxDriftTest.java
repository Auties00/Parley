package com.github.auties00.parley.jitter;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.OpusFormat;
import com.github.auties00.parley.payload.TestPackets;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.ByteBuffer;
import java.util.Optional;
import java.util.PriorityQueue;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// An Opus sender with discontinuous transmission: speech, a long silence carried by a one-byte DTX packet every
/// 400 ms, then speech again starting with the marker bit (a new talkspurt). The sender's sampling clock runs
/// slightly slower than the receiver's, as two crystals do. The silence is played by filling with
/// [AudioPlayout.Silence] at the receiver's pace, so the sender's packets fall behind the schedule a little more
/// every DTX interval. The talkspurt after the silence must still be played: its first packet carries the marker,
/// which the class doc says restarts the schedule at the current target.
@DisplayName("AudioPlayoutBuffer after a long DTX silence from a slow sender clock")
class AudioDtxDriftTest {
    private record Arrival(long at, long order, RtpPacket packet) {
    }

    @ParameterizedTest(name = "{0} ppm slow, {1} s of silence")
    @CsvSource({"0, 60", "1000, 60", "100, 600", "1000, 20"})
    @DisplayName("plays the speech that follows the silence")
    void speechAfterSilence(int slowPpm, int silenceSeconds) {
        var now = new AtomicLong(1_000_000_000L);
        MonotonicClock clock = now::get;
        var buffer = AudioPlayoutBuffer.create(OpusFormat.defaults(), AudioPlayoutConfig.defaults().withClock(clock));
        var queue = new PriorityQueue<Arrival>((a, b) -> a.at != b.at ? Long.compare(a.at, b.at)
                : Long.compare(a.order, b.order));
        // One 20 ms frame of the sender's clock lasts this long on the receiver's
        var frameNanos = 20_000_000L + 20_000_000L * slowPpm / 1_000_000L;
        var speechFrames = 250;
        var silenceFrames = silenceSeconds * 50;
        var sequence = 4000;
        var timestamp = 100_000L;
        var sent = now.get();
        var order = 0L;
        for (var segment = 0; segment < 3; segment++) {
            var speech = segment != 1;
            var count = speech ? speechFrames : silenceFrames;
            for (var index = 0; index < count; index++) {
                ByteBuffer payload;
                if (speech) {
                    payload = ByteBuffer.wrap(new byte[]{(byte) 0xF8, (byte) segment, (byte) index, 1, 2, 3});
                } else if (index % 20 == 0) {
                    payload = ByteBuffer.wrap(new byte[]{(byte) 0xF8});
                } else {
                    payload = null;
                }
                if (payload != null) {
                    var marker = speech && index == 0;
                    queue.add(new Arrival(sent + 40_000_000L, order++, TestPackets.packet(111, marker,
                            sequence & 0xFFFF, timestamp & 0xFFFFFFFFL, payload)));
                    sequence++;
                }
                timestamp += 960;
                sent += frameNanos;
            }
        }
        var end = sent + 1_000_000_000L;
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
        assertTrue(secondSpeechPlayed >= speechFrames - 5, "only " + secondSpeechPlayed + " of " + speechFrames
                + " speech frames after the silence were played; " + buffer.statistics());
    }
}
