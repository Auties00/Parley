package com.github.auties00.parley.rtp.rtcp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// RTCP is network byte order whatever the byte order of the caller's buffer: `writeTo` into a little-endian buffer
/// must write the bytes `encodeCompound` writes, they must parse back to the packet, and the buffer keeps its order.
@DisplayName("RTCP writeTo into a little-endian buffer")
class RtcpWriteToLittleEndianDestinationTest {
    static Stream<RtcpPacket> packets() {
        var report = new ReceptionReport(0x01020304L, 7, -3, 0x00010203L, 40, 0x11223344L, 5);
        return Stream.of(
                new SenderReport(0x0A0B0C0DL, 0x0102030405060708L, 90_000, 10, 1000, List.of(report)),
                new ReceiverReport(0x0A0B0C0DL, List.of(report)),
                SourceDescription.ofCname(0x0A0B0C0DL, "cname"),
                new Bye(List.of(0x0A0B0C0DL), Optional.of("bye")),
                new PictureLossIndication(0x0A0B0C0DL, 0x01020304L),
                new Nack(0x0A0B0C0DL, 0x01020304L, List.of(100, 102, 300)),
                new Remb(0x0A0B0C0DL, 1_000_000, List.of(0x01020304L)),
                TransportFeedback.builder(0x0A0B0C0DL, 0x01020304L, 1000, 5, 1).received(250).lost(2)
                        .received(-1000).build());
    }

    @ParameterizedTest
    @MethodSource("packets")
    @DisplayName("writes the bytes encodeCompound writes")
    void networkOrder(RtcpPacket packet) throws RtcpFormatException {
        var expected = RtcpPacket.encodeCompound(List.of(packet), 0);
        var destination = ByteBuffer.allocate(packet.encodedLength()).order(ByteOrder.LITTLE_ENDIAN);
        packet.writeTo(destination);
        assertEquals(HexFormat.of().formatHex(expected.array()), HexFormat.of().formatHex(destination.array()));
        assertEquals(ByteOrder.LITTLE_ENDIAN, destination.order());
        assertEquals(List.of(packet), RtcpPacket.parseCompound(destination.flip()));
    }
}
