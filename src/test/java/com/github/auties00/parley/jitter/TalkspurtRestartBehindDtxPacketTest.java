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

import static org.junit.jupiter.api.Assertions.assertTrue;

/// An Opus sender with discontinuous transmission on a path of a constant 40 ms: speech, silence carried by a
/// one-byte DTX packet every 400 ms, then speech again starting with the marker bit. The application held the stream
/// at a 300 ms `jitterBufferTarget` during the first speech and cleared it when the silence began, so the buffer
/// still plays 300 ms behind when the next talkspurt starts, and the talkspurt's first packet arrives while the last
/// DTX packet is still buffered. The talkspurt must restart at the current target rather than keep the old delay
/// and shed it later by skipping speech frames.
@DisplayName("AudioPlayoutBuffer at a talkspurt that starts while a DTX packet is buffered")
class TalkspurtRestartBehindDtxPacketTest {
    @Test
    @DisplayName("restarts the schedule at the current target")
    void restartsAtTarget() {
        var now = new AtomicLong(1_000_000_000L);
        MonotonicClock clock = now::get;
        var buffer = AudioPlayoutBuffer.create(OpusFormat.defaults(), AudioPlayoutConfig.defaults()
                .withClock(clock).withJitterBufferTarget(Duration.ofMillis(300)));
        // Speech for 2 s, silence for 1 s (DTX packets at 0, 400 and 800 ms of it), then speech 100 ms after the
        // last DTX packet; one 20 ms frame per tick of the sender
        var packets = new ArrayList<RtpPacket>();
        var sendTimes = new ArrayList<Long>();
        var sequence = 7000;
        var firstSpeechOfSecondTalkspurt = -1;
        var sent = now.get();
        for (var tick = 0; tick < 100 + 45 + 100; tick++) {
            var timestamp = 50_000L + tick * 960L;
            ByteBuffer payload;
            var marker = false;
            if (tick < 100) {
                payload = speech(tick);
            } else if (tick < 145) {
                payload = (tick - 100) % 20 == 0 ? ByteBuffer.wrap(new byte[]{(byte) 0x48}) : null;
            } else {
                payload = speech(tick);
                marker = tick == 145;
                if (marker) {
                    firstSpeechOfSecondTalkspurt = sequence;
                }
            }
            if (payload != null) {
                packets.add(TestPackets.packet(111, marker, sequence++ & 0xFFFF, timestamp, payload));
                sendTimes.add(sent + tick * 20_000_000L);
            }
        }
        var next = 0;
        var end = sent + 6_000_000_000L;
        var cleared = false;
        long firstSpeechArrival = -1;
        long firstSpeechPlayed = -1;
        var missingInSilence = 0;
        List<String> outcomes = new ArrayList<>();
        while (now.get() < end) {
            // The application clears its target as the silence begins
            if (!cleared && now.get() >= sent + 100 * 20_000_000L) {
                buffer.clearJitterBufferTarget();
                cleared = true;
            }
            while (next < packets.size() && sendTimes.get(next) + 40_000_000L <= now.get()) {
                var packet = packets.get(next++);
                if ((packet.sequence() & 0xFFFF) == (firstSpeechOfSecondTalkspurt & 0xFFFF)) {
                    firstSpeechArrival = now.get();
                }
                buffer.insert(packet, now.get());
            }
            Optional<AudioPlayout> outcome;
            while ((outcome = buffer.poll()).isPresent()) {
                if (outcome.get() instanceof AudioPlayout.Frame(var frame, var duration) && frame.size() > 2
                        && frame.data().getShort(1) == 145 && firstSpeechPlayed < 0) {
                    firstSpeechPlayed = now.get();
                }
                if (outcome.get() instanceof AudioPlayout.Missing && firstSpeechArrival >= 0 && firstSpeechPlayed < 0) {
                    missingInSilence++;
                }
            }
            now.addAndGet(1_000_000L);
        }
        var target = buffer.targetDelay().toMillis();
        var delay = (firstSpeechPlayed - firstSpeechArrival) / 1_000_000;
        assertTrue(firstSpeechPlayed >= 0, "the first frame of the second talkspurt never played");
        assertTrue(delay <= target + 40, "the talkspurt started " + delay + " ms after its first packet arrived, "
                + "with a target of " + target + " ms; " + missingInSilence + " Missing outcomes before it, and "
                + buffer.statistics().removedSamplesForAcceleration() + " samples removed for acceleration");
    }

    /// {@return a 20 ms Opus speech payload (SILK wideband, one frame) carrying its tick}
    private static ByteBuffer speech(int tick) {
        var bytes = new byte[40];
        bytes[0] = 0x48;
        ByteBuffer.wrap(bytes).putShort(1, (short) tick);
        return ByteBuffer.wrap(bytes);
    }
}
