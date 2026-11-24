package com.github.auties00.parley.rtp.extension;

import com.github.auties00.parley.rtp.RtpFormatException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Header extension values are network byte order whatever the byte order of the caller's buffer: writing into, and
/// parsing from, a little-endian buffer must give the values a big-endian one gives.
@DisplayName("header extension values in a little-endian buffer")
class HeaderExtensionLittleEndianBufferTest {
    static Stream<HeaderExtension> values() {
        return Stream.of(new TransportSequenceNumber(0x1234),
                new AbsCaptureTime(0x0102030405060708L, OptionalLong.of(0x1112131415161718L)),
                new VideoTiming(1, 0x0102, 0x0304, 0x0506, 0x0708, 0x090A, 0x0B0C),
                new ColorSpace(1, 2, 3, 1, 1, 1, Optional.of(new ColorSpace.HdrMetadata(0x0102, 0x0304, 0x0506,
                        0x0708, 0x090A, 0x0B0C, 0x0D0E, 0x0F10, 0x1112, 0x1314, 0x1516, 0x1718))),
                new VideoLayersAllocation(0, List.of(new VideoLayersAllocation.SpatialLayer(0, 0, List.of(100L),
                        Optional.of(new VideoLayersAllocation.Resolution(0x0280, 0x01E0, 30))))));
    }

    @ParameterizedTest
    @MethodSource("values")
    @DisplayName("writeTo writes the bytes encode writes")
    void writeTo(HeaderExtension value) {
        var destination = ByteBuffer.allocate(value.encodedLength()).order(ByteOrder.LITTLE_ENDIAN);
        value.writeTo(destination);
        assertEquals(HexFormat.of().formatHex(value.encode().array()), HexFormat.of().formatHex(destination.array()));
    }

    @Test
    @DisplayName("the static parse methods read network byte order")
    void parse() throws RtpFormatException {
        var tsn = new TransportSequenceNumber(0x1234);
        assertEquals(tsn, TransportSequenceNumber.parse(tsn.encode().order(ByteOrder.LITTLE_ENDIAN)));
        var capture = new AbsCaptureTime(0x0102030405060708L, OptionalLong.empty());
        assertEquals(capture, AbsCaptureTime.parse(capture.encode().order(ByteOrder.LITTLE_ENDIAN)));
        var timing = new VideoTiming(1, 0x0102, 0x0304, 0x0506, 0x0708, 0x090A, 0x0B0C);
        assertEquals(timing, VideoTiming.parse(timing.encode().order(ByteOrder.LITTLE_ENDIAN)));
    }

    @Test
    @DisplayName("readMandatoryFields reads the frame number in network byte order")
    void dependencyDescriptorFrameNumber() throws RtpFormatException {
        var value = ByteBuffer.wrap(new byte[]{(byte) 0xC1, 0x12, 0x34}).order(ByteOrder.LITTLE_ENDIAN);
        assertEquals(0x1234, DependencyDescriptor.readMandatoryFields(value).frameNumber());
    }

    @Test
    @DisplayName("stamp writes the transport-wide sequence number in network byte order")
    void stamp() {
        var destination = ByteBuffer.allocate(2).order(ByteOrder.LITTLE_ENDIAN);
        TransportSequenceNumber.stamp(destination, 0, 0x1234);
        assertEquals("1234", HexFormat.of().formatHex(destination.array()));
    }
}
