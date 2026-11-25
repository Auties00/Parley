package com.github.auties00.parley.jitter;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Vp8FrameMetadata;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.PacketizerConfig;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.payload.TestPackets;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/// A VP8 temporal layer frame without the layer sync bit (RFC 7741 section 4.2, Y=0) may reference the lower layer
/// frames of its group. When such a reference is lost for good, the frame is not decodable and must be held (or
/// dropped) until the next base layer frame, never handed to the decoder.
@DisplayName("VideoFrameAssembler with a lost VP8 temporal layer reference")
class Vp8LostTemporalReferenceTest {
    private final AtomicLong now = new AtomicLong(5_000_000_000L);

    @Test
    @DisplayName("does not release a non-sync TL2 frame whose TL1 reference never arrived")
    void nonSyncFrameWaitsForLostLowerLayer() {
        MonotonicClock clock = now::get;
        var assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()),
                VideoAssemblerConfig.defaults().withClock(clock), FeedbackSink.NONE);
        var packetizer = PayloadFormat.of(Codec.vp8()).packetizer(PacketizerConfig.defaults().withMaxPayloadSize(100));
        // L1T3: TL0 key, TL2 (sync), TL1 (sync, lost), TL2 (no sync: references the TL1 frame), TL0, TL2 (sync)
        var layers = new int[]{0, 2, 1, 2, 0, 2};
        var sync = new boolean[]{false, true, true, false, false, true};
        var tl0 = new int[]{5, 5, 5, 5, 6, 6};
        var sequence = 1000;
        var frames = new ArrayList<List<RtpPacket>>();
        for (var i = 0; i < layers.length; i++) {
            var metadata = Vp8FrameMetadata.ofTemporalLayer(layers[i], sync[i]).withPictureId(10 + i, tl0[i]);
            var data = new byte[150];
            data[0] = (byte) (i == 0 ? 0x10 : 0x11);
            var frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(data), i * 3000L, i == 0)
                    .withMetadata(metadata);
            var payloads = packetizer.packetize(frame);
            frames.add(TestPackets.packets(payloads, 96, sequence, frame.rtpTimestamp()));
            sequence += payloads.size();
        }
        var released = new ArrayList<Integer>();
        for (var i = 0; i < frames.size(); i++) {
            if (i != 2) {
                for (var packet : frames.get(i)) {
                    assembler.insert(packet, now.get());
                }
            }
            now.addAndGet(TimeUnit.MILLISECONDS.toNanos(33));
            drain(assembler, released);
        }
        // Long past the wait budget: the TL1 frame is given up for good
        for (var step = 0; step < 100; step++) {
            now.addAndGet(TimeUnit.MILLISECONDS.toNanos(10));
            drain(assembler, released);
        }
        assertFalse(released.contains(13), "picture 13 (TL2, Y=0) was released although its TL1 reference, "
                + "picture 12, never arrived; released pictures " + released);
        assertEquals(List.of(10, 11, 14, 15), released, "the frames whose references arrived are released");
    }

    private static void drain(VideoFrameAssembler assembler, List<Integer> released) {
        Optional<EncodedFrame> frame;
        while ((frame = assembler.poll()).isPresent()) {
            var metadata = (Vp8FrameMetadata) frame.get().metadata();
            released.add(metadata.pictureId().orElseThrow());
        }
    }
}
