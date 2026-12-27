package com.github.auties00.parley.jitter;

import com.github.auties00.parley.harness.cost.CostWorkload;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.payload.TestPackets;
import com.github.auties00.parley.rtp.RtpPacket;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/// The cost workloads of the jitter buffers: a video frame assembler flooded with single-packet VP8 inter frames
/// (RFC 7741) whose reference chain starts at a frame that never arrives, so every frame waits undecodable, all
/// within one wait budget (10 microseconds apart).
public final class JitterCostWorkloads {
    private JitterCostWorkloads() {
        throw new AssertionError();
    }

    private static RtpPacket packet(int index) {
        var pictureId = (1 + index) & 0x7FFF;
        return TestPackets.packet(96, true, (1 + index) & 0xFFFF, 1_000L + index, 0x1234L,
                ByteBuffer.wrap(new byte[]{(byte) 0x90, (byte) 0x80, (byte) (0x80 | pictureId >> 8), (byte) pictureId,
                        0x11, 0, 0}), Map.of(), List.of());
    }

    /// `size` undecodable frames inserted into a fresh assembler.
    public static final class UndecodableFlood implements CostWorkload {
        @Override
        public Run prepare(int size) {
            var now = new AtomicLong(1_000_000_000L);
            MonotonicClock clock = now::get;
            var assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()),
                    VideoAssemblerConfig.defaults().withClock(clock), new FeedbackSink() {
                        @Override
                        public void requestKeyFrame() {
                        }

                        @Override
                        public void requestRetransmission(List<Integer> sequences) {
                        }
                    });
            var packets = new RtpPacket[size];
            for (var index = 0; index < size; index++) {
                packets[index] = packet(index);
            }
            return new Run(size, List.of(new Step("insert", () -> {
                for (var packet : packets) {
                    assembler.insert(packet, now.get());
                    now.addAndGet(10_000L);
                }
            })));
        }
    }
}
