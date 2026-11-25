package com.github.auties00.parley.jitter;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.payload.TestPackets;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// A hostile sender floods small single-packet VP8 inter frames whose reference chain starts at a frame that never
/// arrives, so none is decodable. Every complete frame waits in the pending set for the wait budget, and every
/// insert scans the whole set (the expiry loop and the search for a decodable frame), so the work per packet grows
/// with the number of frames received in the last wait budget: CPU quadratic in the packet rate. 40,000 packets of
/// 7 payload bytes (about 2 MB, 10 microseconds apart, all within one wait budget) must be processed in time linear
/// in their number; the 10 s bound is generous (the linear work is a few hundred milliseconds).
@DisplayName("VideoFrameAssembler under a flood of undecodable frames")
class PendingFramesQuadraticTest {
    private static RtpPacket packet(int index) {
        var pictureId = (1 + index) & 0x7FFF;
        return TestPackets.packet(96, true, (1 + index) & 0xFFFF, 1_000L + index, 0x1234L,
                ByteBuffer.wrap(new byte[]{(byte) 0x90, (byte) 0x80, (byte) (0x80 | pictureId >> 8), (byte) pictureId,
                        0x11, 0, 0}), Map.of(), List.of());
    }

    private static long run(int count) {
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
        var packets = new RtpPacket[count];
        for (var index = 0; index < count; index++) {
            packets[index] = packet(index);
        }
        var start = System.nanoTime();
        for (var packet : packets) {
            assembler.insert(packet, now.get());
            now.addAndGet(10_000L);
        }
        return System.nanoTime() - start;
    }

    @Test
    @DisplayName("processes the flood in time linear in its size")
    void flood() {
        run(5_000);
        var elapsed = run(40_000);
        assertTrue(elapsed < 10_000_000_000L, "40,000 packets took " + elapsed / 1_000_000 + " ms");
    }
}
