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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A VP8 stream at 30 fps loses frame 1 for good (retransmissions off), so the frames after it complete but cannot
/// be decoded. The assembler asks for a key frame and the sender answers at once. The key frame arrives while older
/// undecodable frames are still pending; they then time out one after the other, and each timeout must not ask for
/// yet another key frame, since the one that supersedes them is already held (the same frames dropped because a
/// newer decodable frame is released ask for none).
@DisplayName("VideoFrameAssembler with a key frame that follows undecodable frames")
class SpuriousKeyFrameRequestTest {
    private static final long FRAME_NANOS = 33_333_333L;

    private final AtomicLong now = new AtomicLong(1_000_000_000L);

    private final AtomicLong keyFrameRequests = new AtomicLong();

    private static RtpPacket packet(int index, boolean key) {
        var pictureId = 1_000 + index;
        return TestPackets.packet(96, true, 7_000 + index, 90_000L + 3_000L * index, 0x1234_5678L,
                ByteBuffer.wrap(new byte[]{(byte) 0x90, (byte) 0x80, (byte) (0x80 | (pictureId >> 8 & 0x7F)),
                        (byte) pictureId, (byte) (key ? 0x10 : 0x11), (byte) index, 0, 0}),
                Map.of(), List.of());
    }

    /// Runs the scenario, sending the key frame as the next frame after the first key frame request.
    private void scenario(VideoFrameAssembler assembler) {
        var index = 0;
        var keyReleased = false;
        var keySent = false;
        var end = now.get() + 3_000_000_000L;
        var nextFrame = now.get();
        while (now.get() < end) {
            if (now.get() >= nextFrame && index < 16 + 30) {
                var key = index == 0 || keyFrameRequests.get() > 0 && !keySent;
                if (index > 0 && key) {
                    keySent = true;
                }
                if (index != 1) {
                    assembler.insert(packet(index, key), now.get());
                }
                index++;
                nextFrame += FRAME_NANOS;
            }
            while (true) {
                var frame = assembler.poll();
                if (frame.isEmpty()) {
                    break;
                }
                if (frame.get().keyFrame() && keySent) {
                    keyReleased = true;
                }
            }
            now.addAndGet(1_000_000L);
        }
        assertTrue(keyReleased, "the second key frame was never released");
    }

    private VideoFrameAssembler assembler() {
        MonotonicClock clock = now::get;
        return VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()),
                VideoAssemblerConfig.defaults().withClock(clock).withRetransmissions(false), new FeedbackSink() {
                    @Override
                    public void requestKeyFrame() {
                        keyFrameRequests.incrementAndGet();
                    }

                    @Override
                    public void requestRetransmission(List<Integer> sequences) {
                    }
                });
    }

    @Test
    @DisplayName("sends no further key frame request once the requested key frame arrived")
    void oneRequest() {
        var assembler = assembler();
        scenario(assembler);
        assertEquals(1, keyFrameRequests.get(), "key frame requests after the key frame arrived: "
                + assembler.statistics());
    }
}
