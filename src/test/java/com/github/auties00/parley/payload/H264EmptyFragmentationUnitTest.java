package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static com.github.auties00.parley.payload.TestPackets.bytes;
import static com.github.auties00.parley.payload.TestPackets.packet;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// RFC 6184 section 5.8: "An FU payload MAY have any number of octets and MAY be empty"; a sender may close a
/// fragmented NAL unit with an empty FU-A carrying only the E bit, and the receiver must rebuild the NAL unit.
@DisplayName("H.264 accepts an empty FU-A")
class H264EmptyFragmentationUnitTest {
    @Test
    @DisplayName("a NAL unit closed by an FU-A without payload is rebuilt")
    void emptyEndFragment() throws PayloadFormatException {
        var format = PayloadFormat.of(Codec.h264().withFormatParameters(Map.of("packetization-mode", "1")));
        var depacketizer = format.depacketizer();
        // A non-IDR slice (NRI 3, type 1) fragmented as: start with two bytes, middle with two, empty end
        var start = packet(96, false, 10, 9000, bytes(0x7C, 0x81, 0x88, 0x84));
        var middle = packet(96, false, 11, 9000, bytes(0x7C, 0x01, 0x21, 0x22));
        var end = packet(96, true, 12, 9000, bytes(0x7C, 0x41));
        var frame = TestPackets.assemble(depacketizer, List.of(start, middle, end));
        assertArrayEquals(new byte[]{0, 0, 0, 1, 0x61, (byte) 0x88, (byte) 0x84, 0x21, 0x22},
                TestPackets.array(frame.data()));
    }

    @Test
    @DisplayName("an empty FU-A starting an IDR slice is a key frame")
    void emptyKeyFrameStart() {
        var format = PayloadFormat.of(Codec.h264().withFormatParameters(Map.of("packetization-mode", "1")));
        assertTrue(format.isKeyFrame(bytes(0x7C, 0x85)));
    }
}
