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

/// A duplicate of the packet of the newest released frame (a network duplicate, or a retransmission that crossed
/// the original) is a duplicate packet, not a frame: webrtc-stats' `framesReceived` counts the complete frames
/// received and `framesDropped` the frames dropped before decoding, and the duplicate is neither.
@DisplayName("VideoFrameAssembler with a duplicate packet of the last released frame")
class DuplicateOfReleasedFrameCountedTest {
    private static RtpPacket packet(int index) {
        var pictureId = 500 + index;
        return TestPackets.packet(96, true, 2_000 + index, 90_000L + 3_000L * index, 0x1234_5678L,
                ByteBuffer.wrap(new byte[]{(byte) 0x90, (byte) 0x80, (byte) (0x80 | (pictureId >> 8 & 0x7F)),
                        (byte) pictureId, (byte) (index == 0 ? 0x10 : 0x11), 1, 2, 3}),
                Map.of(), List.of());
    }

    @Test
    @DisplayName("counts the duplicate as a discarded packet, not as a received and dropped frame")
    void duplicate() {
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
        var released = 0;
        for (var index = 0; index < 3; index++) {
            assembler.insert(packet(index), now.get());
            now.addAndGet(33_000_000L);
            while (assembler.poll().isPresent()) {
                released++;
            }
            // The same packet again, after its frame was released
            assembler.insert(packet(index), now.get());
            while (assembler.poll().isPresent()) {
                released++;
            }
        }
        var statistics = assembler.statistics();
        assertEquals(3, released);
        assertEquals(3, statistics.framesReceived(), "framesReceived: " + statistics);
        assertEquals(0, statistics.framesDropped(), "framesDropped: " + statistics);
        assertEquals(3, statistics.packetsDiscarded(), "packetsDiscarded: " + statistics);
    }
}
