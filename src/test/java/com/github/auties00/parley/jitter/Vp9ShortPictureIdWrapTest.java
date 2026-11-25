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
import java.util.function.IntPredicate;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// A VP9 sender that uses 7-bit picture ids (`M` clear, RFC 9628 section 4.2), one picture per packet, non-flexible
/// mode without layer indices, a key frame only at the start: the assembler must release every picture across the
/// 127 to 0 wrap of the id, and across a change of the id width.
@DisplayName("VideoFrameAssembler with 7-bit VP9 picture ids")
class Vp9ShortPictureIdWrapTest {
    private static final int PICTURES = 300;

    private static RtpPacket packet(int index, int pictureId, boolean longId) {
        // I=1, P=!key, B=1, E=1
        var first = 0x80 | (index == 0 ? 0 : 0x40) | 0x08 | 0x04;
        var payload = longId
                ? new byte[]{(byte) first, (byte) (0x80 | pictureId >> 8), (byte) pictureId, 1, 2, 3, 4, 5, 6}
                : new byte[]{(byte) first, (byte) (pictureId & 0x7F), 1, 2, 3, 4, 5, 6};
        return TestPackets.packet(98, true, 5_000 + index, 90_000L + 3_000L * index, 0x1234_5678L,
                ByteBuffer.wrap(payload), Map.of(), List.of());
    }

    private static void assertAllReleased(IntPredicate longId) {
        var now = new AtomicLong(1_000_000_000L);
        MonotonicClock clock = now::get;
        var keyFrameRequests = new AtomicLong();
        var assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp9()),
                VideoAssemblerConfig.defaults().withClock(clock), new FeedbackSink() {
                    @Override
                    public void requestKeyFrame() {
                        keyFrameRequests.incrementAndGet();
                    }

                    @Override
                    public void requestRetransmission(List<Integer> sequences) {
                    }
                });
        var released = 0;
        for (var index = 0; index < PICTURES; index++) {
            var pictureId = 30_000 + index;
            var wide = longId.test(index);
            assembler.insert(packet(index, wide ? pictureId & 0x7FFF : pictureId & 0x7F, wide), now.get());
            now.addAndGet(33_000_000L);
            while (assembler.poll().isPresent()) {
                released++;
            }
        }
        assertEquals(PICTURES, released, released + " of " + PICTURES + " pictures released, " + keyFrameRequests
                + " key frame requests, " + assembler.statistics());
        assertEquals(0, keyFrameRequests.get());
    }

    @Test
    @DisplayName("releases every picture across the 127 to 0 wrap of the picture id")
    void wraps() {
        assertAllReleased(_ -> false);
    }

    @Test
    @DisplayName("releases every picture when the picture id width changes between 7 and 15 bits")
    void widthChanges() {
        assertAllReleased(index -> (index / 50) % 2 == 1);
    }
}
