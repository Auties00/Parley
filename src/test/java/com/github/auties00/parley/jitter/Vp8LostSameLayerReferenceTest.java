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

import static org.junit.jupiter.api.Assertions.assertFalse;

/// A VP8 L1T2 stream (RFC 7741): base layer frames (TID 0) start each `TL0PICIDX` group, and the upper layer frame
/// of each group carries no layer sync bit (Y=0), so it may reference the upper layer frame of the previous group, as
/// the libvpx two-layer pattern does through its golden buffer. [ReferenceFinder] documents that such a frame
/// references "the previous frame of the same layer, which waits for every picture between its earliest reference and
/// itself, since a missing one may be a reference". When the previous upper layer frame (picture 11, group 5) is lost
/// for good, the next one (picture 13, group 6) still has a missing picture of its own layer before it, yet it is
/// released at once with only the base layer frame of its group as its reference, so a decoder decodes it against a
/// golden buffer that never received picture 11.
@DisplayName("VideoFrameAssembler with a lost VP8 upper layer frame of the previous group")
class Vp8LostSameLayerReferenceTest {
    private final AtomicLong now = new AtomicLong(5_000_000_000L);

    @Test
    @DisplayName("does not release a non-sync upper layer frame whose previous frame of the layer never arrived")
    void waitsForLostSameLayerFrame() {
        MonotonicClock clock = now::get;
        var assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()),
                VideoAssemblerConfig.defaults().withClock(clock), FeedbackSink.NONE);
        var packetizer = PayloadFormat.of(Codec.vp8()).packetizer(PacketizerConfig.defaults().withMaxPayloadSize(100));
        // Pictures 0..15: even ones TID 0 (picture 0 the key frame), odd ones TID 1 without Y; TL0PICIDX picture / 2
        var sequence = 1000;
        var frames = new ArrayList<List<RtpPacket>>();
        for (var picture = 0; picture < 16; picture++) {
            var metadata = Vp8FrameMetadata.ofTemporalLayer(picture % 2, false).withPictureId(picture, picture / 2);
            var data = new byte[150];
            data[0] = (byte) (picture == 0 ? 0x10 : 0x11);
            var frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(data), picture * 3000L, picture == 0)
                    .withMetadata(metadata);
            var payloads = packetizer.packetize(frame);
            frames.add(TestPackets.packets(payloads, 96, sequence, frame.rtpTimestamp()));
            sequence += payloads.size();
        }
        var released = new ArrayList<Integer>();
        var dependenciesOf13 = new ArrayList<Long>();
        for (var picture = 0; picture < frames.size(); picture++) {
            // Picture 11, the upper layer frame of group 5, is lost for good
            if (picture != 11) {
                for (var packet : frames.get(picture)) {
                    assembler.insert(packet, now.get());
                }
            }
            now.addAndGet(TimeUnit.MILLISECONDS.toNanos(33));
            drain(assembler, released, dependenciesOf13);
        }
        for (var step = 0; step < 100; step++) {
            now.addAndGet(TimeUnit.MILLISECONDS.toNanos(10));
            drain(assembler, released, dependenciesOf13);
        }
        assertFalse(released.contains(13), "picture 13 (TID 1, Y=0) was released with the references "
                + dependenciesOf13 + " although picture 11, the previous frame of its layer, never arrived; released "
                + "pictures " + released);
    }

    private static void drain(VideoFrameAssembler assembler, List<Integer> released, List<Long> dependenciesOf13) {
        Optional<EncodedFrame> frame;
        while ((frame = assembler.poll()).isPresent()) {
            var metadata = (Vp8FrameMetadata) frame.get().metadata();
            var picture = metadata.pictureId().orElseThrow();
            released.add(picture);
            if (picture == 13) {
                dependenciesOf13.addAll(metadata.dependencies());
            }
        }
    }
}
