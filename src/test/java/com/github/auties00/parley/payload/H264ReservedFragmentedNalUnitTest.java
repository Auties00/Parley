package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.H264FrameMetadata;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;
import java.util.Map;

import static com.github.auties00.parley.payload.TestPackets.bytes;
import static com.github.auties00.parley.payload.TestPackets.packet;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// RFC 6184 section 5.4, Table 3: NAL units of the reserved types `0`, `30` and `31` "SHOULD NOT be sent by a sender
/// (direct as packet payloads, as aggregation units in aggregation packets, or as fragmented units in FU packets)
/// and MUST be ignored by a receiver". The depacketizer ignores them as a packet of their own and in a STAP-A; a
/// fragmented one, carried in FU-A packets, must be ignored too.
@DisplayName("H.264 ignores a reserved NAL unit type fragmented in FU-A packets")
class H264ReservedFragmentedNalUnitTest {
    @ParameterizedTest(name = "NAL unit type {0}")
    @ValueSource(ints = {0, 30, 31})
    @DisplayName("the access unit holds the slice alone")
    void ignored(int type) throws PayloadFormatException {
        var format = PayloadFormat.of(Codec.h264().withFormatParameters(Map.of("packetization-mode", "1")));
        var depacketizer = format.depacketizer();
        // A non-IDR slice starting the picture, then a NAL unit of a reserved type fragmented in two FU-A packets
        var slice = packet(96, false, 10, 9000, bytes(0x41, 0x88, 0x84, 0x21));
        var start = packet(96, false, 11, 9000, bytes(0x7C, 0x80 | type, 0x55, 0x66));
        var end = packet(96, true, 12, 9000, bytes(0x7C, 0x40 | type, 0x77, 0x11));
        var frame = TestPackets.assemble(depacketizer, List.of(slice, start, end));
        assertEquals(List.of(1), ((H264FrameMetadata) frame.metadata()).nalUnitTypes(), "NAL unit types passed on");
        assertArrayEquals(new byte[]{0, 0, 0, 1, 0x41, (byte) 0x88, (byte) 0x84, 0x21},
                TestPackets.array(frame.data()));
    }
}
