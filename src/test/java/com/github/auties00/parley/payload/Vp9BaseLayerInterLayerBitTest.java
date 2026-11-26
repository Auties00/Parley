package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Vp9FrameMetadata;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// Checks that the VP9 packetizer never sends the `D` bit on a base spatial layer frame, which RFC 9628 section 4.2
/// forbids ("For the base-layer frame (with SID equal to zero), the D bit MUST be set to zero").
@DisplayName("VP9 packetizer D bit on the base spatial layer")
class Vp9BaseLayerInterLayerBitTest {
    @Test
    @DisplayName("refuses a frame of spatial layer 0 marked inter-layer predicted")
    void baseLayerInterLayerPredictedRefused() {
        var packetizer = new Vp9Format(Codec.vp9()).packetizer();
        assertThrows(IllegalArgumentException.class, () -> packetizer.packetize(frame(OptionalInt.of(0), true)));
    }

    @Test
    @DisplayName("still sends D on a frame of spatial layer 1")
    void upperLayerInterLayerPredictedSent() {
        var payloads = new Vp9Format(Codec.vp9()).packetizer().packetize(frame(OptionalInt.of(1), true));
        // required byte, two picture id bytes, then TID|U|SID|D
        var layers = payloads.getFirst().payload().get(3) & 0xFF;
        assertEquals(1, (layers >>> 1) & 0x07, "SID");
        assertEquals(1, layers & 0x01, "D");
    }

    private static EncodedFrame frame(OptionalInt spatialId, boolean interLayerPredicted) {
        var metadata = new Vp9FrameMetadata(OptionalInt.of(7), 15, OptionalInt.of(3), spatialId, OptionalInt.of(0),
                false, interLayerPredicted, true, false, false, List.of(), Optional.empty(), true, Optional.empty(),
                OptionalLong.empty(), List.of());
        return EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(new byte[]{1, 2, 3, 4}), 90_000, false)
                .withMetadata(metadata);
    }
}
