package com.github.auties00.parley.rtp.rtcp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;

import static org.junit.jupiter.api.Assertions.assertThrows;

/// A source description item whose value is not UTF-8 decodes to replacement characters that re-encode longer (one
/// byte `0x80` becomes the three bytes of U+FFFD), so a maximum-length description of such items no longer fits
/// `RtcpPacket.MAX_LENGTH` once parsed; the parser must report it as [RtcpFormatException].
@DisplayName("SDES parsing of non-UTF-8 items at the length limit")
class SourceDescriptionParseThrowsIllegalArgumentTest {
    @Test
    @DisplayName("a maximum-length SDES of non-UTF-8 items fails with RtcpFormatException")
    void nonUtf8ItemsAtMaximumLength() {
        var length = RtcpPacket.MAX_LENGTH;
        var buffer = ByteBuffer.allocate(length);
        buffer.put((byte) 0x81).put((byte) RtcpPacket.SOURCE_DESCRIPTION).putShort((short) (length / 4 - 1));
        buffer.putInt(0x11223344);
        // NAME items of one byte 0x80, then the terminating null byte and zero padding
        while (buffer.remaining() >= 3 + 4) {
            buffer.put((byte) 2).put((byte) 1).put((byte) 0x80);
        }
        while (buffer.hasRemaining()) {
            buffer.put((byte) 0);
        }
        buffer.flip();
        assertThrows(RtcpFormatException.class, () -> RtcpPacket.parseCompound(buffer));
    }
}
