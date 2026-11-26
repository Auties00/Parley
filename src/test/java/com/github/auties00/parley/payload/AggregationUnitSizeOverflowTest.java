package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.DisplayName;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;

/// The NAL unit size field of an H.264 STAP-A (RFC 6184 section 5.7.1) and of an H.265 aggregation packet (RFC 7798
/// section 4.4.2) has 16 bits. [PacketizerConfig] accepts any payload size from 64 up, so with a payload size above
/// 65,537 bytes a NAL unit of more than 65,535 bytes fits an aggregation packet next to another one; its size must
/// not be written modulo 65,536, or the receiver reads a different access unit.
@DisplayName("aggregation packets with a NAL unit over 65,535 bytes")
class AggregationUnitSizeOverflowTest {
    @ParameterizedTest
    @ValueSource(strings = {"H264", "H265"})
    @DisplayName("round trip unchanged at a payload size of 140,000 bytes")
    void roundTrip(String name) throws PayloadFormatException {
        var h264 = name.equals("H264");
        PayloadFormat format = h264
                ? new H264Format(Codec.h264().withFormatParameters(Map.of("packetization-mode", "1")))
                : new H265Format(Codec.h265());
        var out = new ByteArrayOutputStream();
        // A large slice, then a small one: together under the payload size
        for (var size : new int[]{70_000, 10}) {
            out.writeBytes(NalUnits.START_CODE);
            var nal = new byte[size];
            for (var index = 0; index < size; index++) {
                nal[index] = (byte) (1 + index % 200);
            }
            if (h264) {
                nal[0] = 0x41;
            } else {
                nal[0] = 0x02;
                nal[1] = 0x01;
            }
            out.writeBytes(nal);
        }
        var data = out.toByteArray();
        var payloads = format.packetizer(PacketizerConfig.defaults().withMaxPayloadSize(140_000))
                .packetize(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(data), 3000, false));
        var frame = TestPackets.assemble(format.depacketizer(), TestPackets.packets(payloads, 96, 1, 3000));
        assertArrayEquals(data, frame.toByteArray());
    }
}
