package com.github.auties00.parley.jitter;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Vp8FrameMetadata;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.PacketizerConfig;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.payload.TestPackets;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// RFC 7741 section 4.2: a VP8 frame with the `Y` bit depends only on the base layer (TID = 0) frame, so a TL2 layer
/// sync frame references the TL0 frame of its `TL0PICIDX` group and not its TL1 frame.
///
/// The stream is VP8 with three temporal layers, groups of four pictures: TL0, TL1 (without `Y`, so it references the
/// previous TL1 frame), TL2 with `Y`, TL2 without `Y`. Losing picture 3, a TL2 frame, makes the TL1 frame of the next
/// group (picture 5) undecodable, while the layer sync frame after it (picture 6) still depends only on picture 4.
@DisplayName("VideoFrameAssembler with a VP8 TL2 layer sync frame")
class Vp8LayerSyncReferenceTest {
    private final AtomicLong now = new AtomicLong(1_000_000_000L);

    @Test
    @DisplayName("is released when the TL1 frame before it in its group cannot be decoded")
    void releasedWithoutTl1() {
        var run = run(3);
        assertTrue(run.released().contains(6), "picture 6 (TL2, Y=1), which depends only on picture 4, was not "
                + "released; released pictures " + run.released());
    }

    @Test
    @DisplayName("is released with the TL0 frame of its group as its only dependency")
    void dependsOnlyOnTl0() {
        var run = run(-1);
        assertEquals(List.of(run.ids().get(4)), run.dependencies().get(6), "the dependencies of picture 6 (frame "
                + "ids: picture 4 is " + run.ids().get(4) + ", picture 5 is " + run.ids().get(5) + ")");
    }

    /// What one run released.
    ///
    /// @param released     the pictures released, in order
    /// @param dependencies the dependencies of each picture released
    /// @param ids          the frame id of each picture released
    private record Run(List<Integer> released, Map<Integer, List<Long>> dependencies, Map<Integer, Long> ids) {
    }

    /// {@return what the assembler released of 12 pictures with `lost`, or none for `-1`, never arriving}
    private Run run(int lost) {
        MonotonicClock clock = now::get;
        var format = PayloadFormat.of(Codec.vp8());
        var assembler = VideoFrameAssembler.create(format, VideoAssemblerConfig.defaults().withClock(clock),
                FeedbackSink.NONE);
        var packetizer = format.packetizer(PacketizerConfig.defaults());
        var sequence = 3000;
        var released = new ArrayList<Integer>();
        Map<Integer, List<Long>> dependencies = new HashMap<>();
        Map<Integer, Long> ids = new HashMap<>();
        for (var picture = 0; picture < 12 + 30; picture++) {
            if (picture < 12) {
                var temporal = switch (picture % 4) {
                    case 0 -> 0;
                    case 1 -> 1;
                    default -> 2;
                };
                var sync = picture % 4 == 2 || picture == 1;
                var metadata = Vp8FrameMetadata.ofTemporalLayer(temporal, sync).withPictureId(picture, picture / 4);
                var data = new byte[120];
                data[0] = (byte) (picture == 0 ? 0x10 : 0x11);
                var frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(data), picture * 3000L, picture == 0)
                        .withMetadata(metadata);
                var payloads = packetizer.packetize(frame);
                if (picture != lost) {
                    for (var packet : TestPackets.packets(payloads, 96, sequence, frame.rtpTimestamp())) {
                        assembler.insert(packet, now.get());
                    }
                }
                sequence += payloads.size();
            }
            now.addAndGet(33_000_000L);
            Optional<EncodedFrame> frame;
            while ((frame = assembler.poll()).isPresent()) {
                var metadata = (Vp8FrameMetadata) frame.get().metadata();
                var pictureId = metadata.pictureId().orElseThrow();
                released.add(pictureId);
                dependencies.put(pictureId, metadata.dependencies());
                ids.put(pictureId, metadata.frameId().orElseThrow());
            }
        }
        assembler.close();
        return new Run(released, dependencies, ids);
    }
}
