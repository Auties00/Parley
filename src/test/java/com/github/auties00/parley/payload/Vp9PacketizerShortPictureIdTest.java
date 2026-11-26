package com.github.auties00.parley.payload;

import com.github.auties00.parley.jitter.FeedbackSink;
import com.github.auties00.parley.jitter.VideoAssemblerConfig;
import com.github.auties00.parley.jitter.VideoFrameAssembler;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Vp9FrameMetadata;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// A frame whose metadata gives a 7-bit picture id (`pictureIdBits` 7, as the depacketizer reports a 7-bit stream,
/// so a relayed stream carries it) is sent in the 7-bit field: in the 15-bit field its 127 to 0 wrap would read as a
/// step 127 pictures back, and a receiver would drop the pictures after every wrap until a key frame.
@DisplayName("the VP9 packetizer with 7-bit picture ids")
class Vp9PacketizerShortPictureIdTest {
    @Test
    @DisplayName("writes ids a receiver unwraps as consecutive pictures across the 127 to 0 wrap")
    void wrap() throws PayloadFormatException {
        var packetizer = PayloadFormat.of(Codec.vp9()).packetizer(PacketizerConfig.defaults());
        var depacketizer = PayloadFormat.of(Codec.vp9()).depacketizer();
        var ids = new ArrayList<Integer>();
        var bits = new ArrayList<Integer>();
        for (var picture = 120; picture < 136; picture++) {
            var metadata = new Vp9FrameMetadata(OptionalInt.of(picture & 0x7F), 7, OptionalInt.empty(),
                    OptionalInt.empty(), OptionalInt.empty(), false, false, picture != 120, false, true,
                    picture == 120 ? List.of() : List.of(1), Optional.empty(), true, Optional.empty(),
                    OptionalLong.empty(), List.of());
            var frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(new byte[]{1, 2, 3}), picture * 3000L,
                    picture == 120).withMetadata(metadata);
            var packets = TestPackets.packets(packetizer.packetize(frame), 96, picture, picture * 3000L);
            var parsed = TestPackets.assemble(depacketizer, packets);
            var received = (Vp9FrameMetadata) parsed.metadata();
            ids.add(received.pictureId().getAsInt());
            bits.add(received.pictureIdBits());
        }
        for (var index = 1; index < ids.size(); index++) {
            var width = bits.get(index);
            var step = Math.floorMod(ids.get(index) - ids.get(index - 1), 1 << width);
            assertEquals(1, step, "picture " + (120 + index) + ": id " + ids.get(index) + " (" + width
                    + " bits) after " + ids.get(index - 1) + "; ids " + ids + ", widths " + bits);
        }
    }

    @Test
    @DisplayName("lets a receiver release every frame of a 7-bit numbered stream")
    void released() {
        var now = new AtomicLong(1_000_000_000L);
        var assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp9()),
                VideoAssemblerConfig.defaults().withClock(now::get), FeedbackSink.NONE);
        var packetizer = PayloadFormat.of(Codec.vp9()).packetizer(PacketizerConfig.defaults());
        var released = 0;
        for (var picture = 0; picture < 300; picture++) {
            var metadata = new Vp9FrameMetadata(OptionalInt.of(picture & 0x7F), 7, OptionalInt.empty(),
                    OptionalInt.empty(), OptionalInt.empty(), false, false, picture != 0, false, true,
                    picture == 0 ? List.of() : List.of(1), Optional.empty(), true, Optional.empty(),
                    OptionalLong.empty(), List.of());
            var frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(new byte[]{1, 2, 3}), picture * 3000L,
                    picture == 0).withMetadata(metadata);
            for (var packet : TestPackets.packets(packetizer.packetize(frame), 96, picture, picture * 3000L)) {
                assembler.insert(packet, now.get());
            }
            now.addAndGet(33_000_000L);
            while (assembler.poll().isPresent()) {
                released++;
            }
        }
        assertEquals(300, released);
    }
}
