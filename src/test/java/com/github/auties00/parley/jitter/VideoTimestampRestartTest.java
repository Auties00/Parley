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

import static org.junit.jupiter.api.Assertions.assertTrue;

/// A VP8 sender on one SSRC restarts its picture ids lower and its RTP timestamps from another random base (an
/// encoder or pipeline restart), starting the new numbering with a key frame and sending a key frame every 30 frames.
/// The assembler must follow the new numbering from a key frame, as it does when only the picture ids restart.
@DisplayName("VideoFrameAssembler after a picture id and RTP timestamp restart on one SSRC")
class VideoTimestampRestartTest {
    private static final long SSRC = 0x1234_5678L;

    private final AtomicLong now = new AtomicLong(1_000_000_000L);

    private static RtpPacket packet(int sequence, long timestamp, int pictureId, boolean key) {
        return TestPackets.packet(96, true, sequence & 0xFFFF, timestamp & 0xFFFF_FFFFL, SSRC,
                ByteBuffer.wrap(new byte[]{(byte) 0x90, (byte) 0x80, (byte) (0x80 | (pictureId >> 8 & 0x7F)),
                        (byte) pictureId, (byte) (key ? 0x10 : 0x11), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}),
                Map.of(), List.of());
    }

    @ParameterizedTest(name = "sequence numbers from {0}, timestamps from {1}")
    @CsvSource({"1100, 1000", "1100, 3000000000", "40000, 1000", "1600, 1000", "40000, 3000000000"})
    @DisplayName("releases the frames of the new numbering from its first key frame")
    void restart(int newSequence, long newTimestamp) {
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
        // 100 frames: sequence 1000.., timestamps 2,000,000,000.., picture ids 20,000..
        var timestamp = 2_000_000_000L;
        for (var index = 0; index < 100; index++) {
            assembler.insert(packet(1_000 + index, timestamp += 3_000, 20_000 + index, index == 0), now.get());
            now.addAndGet(33_000_000);
            while (assembler.poll().isPresent()) {
                // drained
            }
        }
        timestamp = newTimestamp;
        var released = 0;
        for (var index = 0; index < 300; index++) {
            assembler.insert(packet(newSequence + index, timestamp += 3_000, 5_000 + index, index % 30 == 0),
                    now.get());
            now.addAndGet(33_000_000);
            while (assembler.poll().isPresent()) {
                released++;
            }
        }
        assertTrue(released >= 270, released + " of 300 frames released after the restart, "
                + keyFrameRequests + " key frame requests, " + assembler.statistics());
    }
}
