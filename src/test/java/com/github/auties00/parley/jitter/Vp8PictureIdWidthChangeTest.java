package com.github.auties00.parley.jitter;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.payload.TestPackets;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// A VP8 sender whose picture ids continue one numbering but change width mid-stream, from 7 to 15 bits or back.
/// RFC 7741 section 4.2: "The receiver MUST NOT assume that the number of bits in PictureID stays the same through
/// the session." Every frame continues the previous one (no key frame after the first), so every frame must be
/// released.
@DisplayName("VideoFrameAssembler with VP8 picture ids that change width")
class Vp8PictureIdWidthChangeTest {
    private static RtpPacket packet(int sequence, long timestamp, int pictureId, boolean longId, boolean key) {
        var payload = longId
                ? new byte[]{(byte) 0x90, (byte) 0x80, (byte) (0x80 | (pictureId >> 8 & 0x7F)), (byte) pictureId,
                (byte) (key ? 0x10 : 0x11), 0, 0, 0, 0, 0, 0, 0}
                : new byte[]{(byte) 0x90, (byte) 0x80, (byte) (pictureId & 0x7F), (byte) (key ? 0x10 : 0x11), 0, 0,
                0, 0, 0, 0, 0};
        return TestPackets.packet(96, true, sequence & 0xFFFF, timestamp & 0xFFFF_FFFFL, 0x1234_5678L,
                ByteBuffer.wrap(payload), Map.of(), List.of());
    }

    @ParameterizedTest(name = "starting with long ids: {0}, first picture id {1}")
    @CsvSource({"false, 20", "true, 20", "false, 1000", "true, 1000", "false, 32740", "true, 32740"})
    @DisplayName("releases every frame across the width change")
    void widthChange(boolean startLong, int firstPictureId) {
        var now = new AtomicLong(1_000_000_000L);
        MonotonicClock clock = now::get;
        var keyFrameRequests = new AtomicLong();
        var assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()),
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
        var frames = 100;
        for (var index = 0; index < frames; index++) {
            var longId = index < 50 == startLong;
            assembler.insert(packet(3_000 + index, 90_000L + 3_000L * index, (firstPictureId + index) & 0x7FFF,
                            longId, index == 0),
                    now.get());
            now.addAndGet(33_000_000L);
            while (assembler.poll().isPresent()) {
                released++;
            }
        }
        now.addAndGet(1_000_000_000L);
        while (assembler.poll().isPresent()) {
            released++;
        }
        assertEquals(frames, released, released + " of " + frames + " frames released, " + keyFrameRequests
                + " key frame requests, " + assembler.statistics());
    }
}
