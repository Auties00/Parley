package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.H264FrameMetadata;
import com.github.auties00.parley.media.H265FrameMetadata;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;

/// An H.265 access unit may hold NAL units of the unspecified types 48..63, which HEVC leaves to external use (Dolby
/// Vision carries its RPU in type 62 and its enhancement layer in type 63). RFC 7798 reuses those types as payload
/// structures (48 AP, 49 FU, 50 PACI) and section 6 forbids passing them to the decoder, so a sender cannot carry them
/// as they are: one sent as a single NAL unit packet or inside an AP makes the receiver reject the packet, and the whole
/// access unit with it. H.264 has the same problem with its unspecified types 24..29, which RFC 6184 reuses for STAP-A,
/// STAP-B, MTAP and FU packets. The packetizer drops such units and sends the rest of the access unit.
@DisplayName("H.264 and H.265 packetizers with an access unit holding a NAL unit of an unspecified type the payload format reuses")
class NalPacketizerUnspecifiedNalTypeTest {
    /// A TRAIL_R slice with `first_slice_segment_in_pic_flag` set.
    private static final byte[] SLICE = {0x02, 0x01, (byte) 0xD0, 0x11, 0x22, 0x33, 0x44, 0x55};

    @ParameterizedTest(name = "type {0}")
    @ValueSource(ints = {62, 63, 48, 49})
    @DisplayName("H.265")
    void h265(int type) {
        // A Dolby Vision RPU-like unit: the header of the type, then some bytes
        var unspecified = new byte[]{(byte) (type << 1), 0x01, 0x7C, 0x01, 0x19, 0x08, 0x09, 0x10};
        var stream = new ByteArrayOutputStream();
        for (var nal : List.of(SLICE, unspecified)) {
            stream.writeBytes(new byte[]{0, 0, 0, 1});
            stream.writeBytes(nal);
        }
        var format = PayloadFormat.of(Codec.h265());
        var frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(stream.toByteArray()), 9000, false);
        // Both the default payload size (one AP) and the smallest one
        for (var maxPayload : new int[]{PacketizerConfig.DEFAULT_PAYLOAD_SIZE, PacketizerConfig.MIN_PAYLOAD_SIZE}) {
            var payloads = format.packetizer(new PacketizerConfig(maxPayload, false)).packetize(frame);
            try {
                var received = TestPackets.assemble(format.depacketizer(),
                        TestPackets.packets(payloads, 96, 100, 9000));
                assertEquals(List.of(1), ((H265FrameMetadata) received.metadata()).nalUnitTypes(),
                        "NAL unit types delivered at max payload " + maxPayload);
            } catch (PayloadFormatException exception) {
                fail("the receiver rejects the packetizer's own output at max payload " + maxPayload + ": "
                        + exception.getMessage());
            }
        }
    }

    @ParameterizedTest(name = "type {0}")
    @ValueSource(ints = {24, 25, 26, 27, 28, 29})
    @DisplayName("H.264, packetization mode 1")
    void h264(int type) {
        // A unit of the unspecified type, then a non-IDR slice too large to aggregate with it
        var unspecified = new byte[40];
        Arrays.fill(unspecified, (byte) 0x5A);
        unspecified[0] = (byte) (0x60 | type);
        var slice = new byte[1500];
        Arrays.fill(slice, (byte) 0x3C);
        slice[0] = 0x61;
        slice[1] = (byte) 0x88;
        var stream = new ByteArrayOutputStream();
        for (var nal : List.of(unspecified, slice)) {
            stream.writeBytes(new byte[]{0, 0, 0, 1});
            stream.writeBytes(nal);
        }
        var format = PayloadFormat.of(Codec.of("video/H264", 90000)
                .withFormatParameters(Map.of("packetization-mode", "1")));
        var frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(stream.toByteArray()), 9000, false);
        var payloads = format.packetizer().packetize(frame);
        try {
            var received = TestPackets.assemble(format.depacketizer(), TestPackets.packets(payloads, 96, 100, 9000));
            assertEquals(List.of(1), ((H264FrameMetadata) received.metadata()).nalUnitTypes(),
                    "NAL unit types delivered");
        } catch (PayloadFormatException exception) {
            fail("the receiver rejects the packetizer's own output: " + exception.getMessage());
        }
    }
}
