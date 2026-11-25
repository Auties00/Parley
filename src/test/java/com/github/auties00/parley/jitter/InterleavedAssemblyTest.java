package com.github.auties00.parley.jitter;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.InterleavedH265;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers [VideoFrameAssembler] over an H.265 stream that interleaves access units (RFC 7798 with
/// `sprop-depack-buf-nalus` above zero): packets reach the deinterleaver in sequence number order whatever their
/// arrival order, a lost packet is skipped once given up, and the units left in the buffer are flushed when the
/// stream pauses.
@DisplayName("VideoFrameAssembler with interleaved H.265")
class InterleavedAssemblyTest {
    private final AtomicLong now = new AtomicLong(5_000_000_000L);
    private final MonotonicClock clock = now::get;

    private VideoFrameAssembler assembler(List<InterleavedH265.Unit> transmission) {
        var format = InterleavedH265.format(Math.max(1, InterleavedH265.maxDonDiff(transmission)),
                Math.max(1, InterleavedH265.depackBufNalus(transmission)), 0);
        return VideoFrameAssembler.create(format, VideoAssemblerConfig.defaults().withClock(clock)
                .withRetransmissions(false), FeedbackSink.NONE);
    }

    private static List<EncodedFrame> drain(VideoFrameAssembler assembler) {
        var result = new ArrayList<EncodedFrame>();
        Optional<EncodedFrame> frame;
        while ((frame = assembler.poll()).isPresent()) {
            result.add(frame.get());
        }
        return result;
    }

    private void advance(long millis) {
        now.addAndGet(TimeUnit.MILLISECONDS.toNanos(millis));
    }

    @Test
    @DisplayName("releases interleaved access units in decoding order from packets arriving out of order")
    void reordered() {
        var random = FuzzInputs.random(11);
        var decoding = InterleavedH265.stream(20, 3, 65_000);
        for (var trial = 0; trial < FuzzInputs.iterations(16); trial++) {
            var transmission = InterleavedH265.shuffle(decoding, 5, random);
            var packets = new ArrayList<>(InterleavedH265.packets(transmission, 65_530));
            // Swaps neighbours, as the network may
            for (var index = random.nextInt(3); index + 1 < packets.size(); index += 3) {
                var swapped = packets.get(index);
                packets.set(index, packets.get(index + 1));
                packets.set(index + 1, swapped);
            }
            var assembler = assembler(transmission);
            var frames = new ArrayList<EncodedFrame>();
            for (var packet : packets) {
                assembler.insert(packet, now.get());
                frames.addAll(drain(assembler));
            }
            for (var round = 0; round < 10; round++) {
                advance(500);
                frames.addAll(drain(assembler));
            }
            assertEquals(20, frames.size(), "trial " + trial);
            for (var index = 0; index < 20; index++) {
                assertArrayEquals(InterleavedH265.annexB(decoding, index), frames.get(index).toByteArray(),
                        "trial " + trial + ", access unit " + index);
            }
            assertEquals(20, assembler.statistics().framesReceived(), "trial " + trial);
        }
    }

    @Test
    @DisplayName("skips a lost packet once given up and resumes at the next key frame")
    void loss() {
        var decoding = new ArrayList<>(InterleavedH265.stream(6, 2, 0));
        var second = InterleavedH265.stream(4, 2, decoding.size());
        for (var unit : second) {
            decoding.add(new InterleavedH265.Unit(unit.accessUnit() + 6, unit.don(), unit.nal()));
        }
        List<RtpPacket> packets = InterleavedH265.packets(decoding, 10);
        var assembler = assembler(decoding);
        var frames = new ArrayList<EncodedFrame>();
        for (var index = 0; index < packets.size(); index++) {
            if (index != 8) {
                assembler.insert(packets.get(index), now.get());
            }
            advance(5);
            frames.addAll(drain(assembler));
        }
        for (var round = 0; round < 10; round++) {
            advance(500);
            frames.addAll(drain(assembler));
        }
        var timestamps = frames.stream().map(EncodedFrame::rtpTimestamp).toList();
        assertEquals(0L, timestamps.getFirst());
        assertTrue(timestamps.contains(6 * 3000L), "the key frame after the loss");
        assertTrue(!timestamps.contains(3 * 3000L), "a frame after the loss before the key frame");
        assertTrue(assembler.statistics().framesDropped() >= 1);
        for (var frame : frames) {
            assertArrayEquals(InterleavedH265.annexB(decoding, (int) (frame.rtpTimestamp() / 3000)),
                    frame.toByteArray());
        }
    }
}
