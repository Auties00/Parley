package com.github.auties00.parley.rtp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.HexFormat;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// An RTP packet is network byte order whatever the byte order of the caller's buffer, so a writer into a
/// little-endian buffer must write the same bytes as one into a big-endian buffer.
@DisplayName("RTP packet writer into a little-endian buffer")
class RtpPacketWriterLittleEndianDestinationTest {
    private static String write(ByteOrder order) {
        var destination = ByteBuffer.allocate(256).order(order);
        var packet = RtpPacketWriter.into(destination).payloadType(96).sequence(0x1234).timestamp(0x01020304L)
                .ssrc(0x0A0B0C0DL).csrcs(List.of(0x11223344L))
                .extension(1, ByteBuffer.wrap(new byte[]{1, 2}))
                .payload(ByteBuffer.wrap(new byte[]{9, 9, 9})).finish();
        var bytes = new byte[packet.remaining()];
        packet.get(bytes);
        return HexFormat.of().formatHex(bytes);
    }

    @Test
    @DisplayName("writes the sequence number, timestamp, SSRC, CSRC and extension header in network byte order")
    void networkOrder() {
        assertEquals(write(ByteOrder.BIG_ENDIAN), write(ByteOrder.LITTLE_ENDIAN));
    }

    @Test
    @DisplayName("a packet written into a little-endian buffer parses back to the fields it was given")
    void parsesBack() throws RtpFormatException {
        var destination = ByteBuffer.allocate(256).order(ByteOrder.LITTLE_ENDIAN);
        var packet = RtpPacket.parse(RtpPacketWriter.into(destination).payloadType(96).sequence(0x1234)
                .timestamp(0x01020304L).ssrc(0x0A0B0C0DL).payload(ByteBuffer.wrap(new byte[]{9})).finish());
        assertEquals(0x1234, packet.sequence());
        assertEquals(0x01020304L, packet.timestamp());
        assertEquals(0x0A0B0C0DL, packet.ssrc());
    }
}
