package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.H265FrameMetadata;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.util.List;

import static com.github.auties00.parley.payload.TestPackets.bytes;
import static com.github.auties00.parley.payload.TestPackets.packet;
import static org.junit.jupiter.api.Assertions.assertFalse;

/// RFC 7798 section 6: "NAL-unit-like structures with NAL unit type values in the range of 48 to 63, inclusive, MUST
/// NOT be passed to the decoder." A unit of such a type inside an aggregation packet, or a fragmentation unit whose
/// `FuType` is one, must not end up in the access unit the depacketizer hands to the decoder.
@DisplayName("H.265 passes no NAL unit of type 48 to 63 to the decoder")
class H265PayloadStructureTypeTest {
    /// {@return the NAL unit types of the access unit two packets assemble into, or an empty list when the
    /// depacketizer refuses them}
    private static List<Integer> types(byte[] first, byte[] second) {
        var depacketizer = PayloadFormat.of(Codec.h265()).depacketizer();
        try {
            var frame = TestPackets.assemble(depacketizer, List.of(packet(96, false, 1, 0, ByteBuffer.wrap(first)),
                    packet(96, true, 2, 0, ByteBuffer.wrap(second))));
            return ((H265FrameMetadata) frame.metadata()).nalUnitTypes();
        } catch (PayloadFormatException exception) {
            return List.of();
        }
    }

    @ParameterizedTest(name = "type {0}")
    @ValueSource(ints = {48, 49, 50, 55, 63})
    @DisplayName("in an aggregation packet")
    void aggregated(int type) {
        // A TRAIL_R slice starting the picture, then an AP of a TRAIL_R slice and a unit whose header has the type
        var slice = new byte[]{0x02, 0x01, (byte) 0xC0, 0x11};
        var ap = bytes(0x60, 0x01, 0x00, 0x04, 0x02, 0x01, 0x40, 0x22, 0x00, 0x04, type << 1, 0x01, 0x33, 0x44);
        var types = types(slice, TestPackets.array(ap));
        assertFalse(types.stream().anyMatch(value -> value >= 48), "types passed on: " + types);
    }

    @ParameterizedTest(name = "type {0}")
    @ValueSource(ints = {48, 49, 50, 55, 63})
    @DisplayName("as the type of a fragmentation unit")
    void fragmented(int type) {
        var start = TestPackets.array(bytes(0x62, 0x01, 0x80 | type, 0x10, 0x20));
        var end = TestPackets.array(bytes(0x62, 0x01, 0x40 | type, 0x30, 0x40));
        var types = types(start, end);
        assertFalse(types.stream().anyMatch(value -> value >= 48), "types passed on: " + types);
    }

    @ParameterizedTest(name = "type {0}")
    @ValueSource(ints = {48, 49, 50, 55, 63})
    @DisplayName("an aggregation packet holding one is not a key frame")
    void aggregatedKeyFrame(int type) {
        // An IDR_W_RADL slice, then a unit whose header has the type
        var ap = bytes(0x60, 0x01, 0x00, 0x04, 0x26, 0x01, 0xC0, 0x11, 0x00, 0x04, type << 1, 0x01, 0x33, 0x44);
        assertFalse(PayloadFormat.of(Codec.h265()).isKeyFrame(ap));
    }
}
