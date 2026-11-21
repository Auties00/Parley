package com.github.auties00.parley.stun;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.HexFormat;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A STUN message is a sequence of bytes in network order whatever the byte order of the [ByteBuffer] that holds it:
/// a buffer's order only tells its own multi-byte accessors how to read. [StunMessage#isStun(ByteBuffer)],
/// [StunMessage#frameLength(ByteBuffer)], [StunMessage#decode(ByteBuffer)] and the reading and writing of a
/// [StunTransactionId] take "the buffer's remaining bytes", so a caller's little-endian buffer (a direct buffer in
/// native order, a buffer shared with a little-endian protocol) must give the same answers as a big-endian one, as
/// the RTP and RTCP codecs do.
@DisplayName("STUN codec over a little-endian buffer")
class StunLittleEndianBufferTest {
    private static final StunMessage REQUEST = StunMessage.of(StunClass.REQUEST, StunMethod.BINDING,
            new StunTransactionId(0x0102030405060708L, 0x090A0B0C),
            List.of(new StunAttribute.Priority(0x6E0001FFL), new StunAttribute.Username("remote:local")));

    private static ByteBuffer littleEndianCopy(ByteBuffer encoded) {
        var copy = ByteBuffer.allocate(encoded.remaining()).order(ByteOrder.LITTLE_ENDIAN);
        copy.put(encoded.duplicate()).flip();
        return copy;
    }

    @Test
    @DisplayName("isStun recognizes a message held by a little-endian buffer")
    void isStun() {
        var packet = littleEndianCopy(REQUEST.encode(StunKey.shortTerm("password"), StunIntegrity.HMAC_SHA1, true));
        assertTrue(StunMessage.isStun(packet), "a valid STUN message is not recognized in a little-endian buffer");
    }

    @Test
    @DisplayName("frameLength reads the header length in network order")
    void frameLength() {
        var encoded = REQUEST.encode(true);
        assertEquals(encoded.remaining(), StunMessage.frameLength(littleEndianCopy(encoded)));
    }

    @Test
    @DisplayName("decode reads a message held by a little-endian buffer")
    void decode() {
        var key = StunKey.shortTerm("password");
        var packet = littleEndianCopy(REQUEST.encode(key, StunIntegrity.HMAC_SHA1, true));
        var decoded = assertDoesNotThrow(() -> StunMessage.decode(packet),
                "a valid STUN message does not decode from a little-endian buffer");
        assertEquals(REQUEST.transactionId(), decoded.transactionId());
        assertEquals(REQUEST.attribute(StunAttribute.Username.class), decoded.attribute(StunAttribute.Username.class));
        assertTrue(decoded.verifyIntegrity(key));
    }

    @Test
    @DisplayName("a transaction id is written to and read from a little-endian buffer in network order")
    void transactionId() {
        var id = REQUEST.transactionId();
        var written = ByteBuffer.allocate(StunTransactionId.LENGTH).order(ByteOrder.LITTLE_ENDIAN);
        id.write(written);
        assertEquals("0102030405060708090a0b0c", HexFormat.of().formatHex(written.array()),
                "the id is not written as its 12 bytes in network order");
        var wire = ByteBuffer.wrap(id.toByteArray()).order(ByteOrder.LITTLE_ENDIAN);
        assertEquals(id, StunTransactionId.read(wire, 0), "the id is not read as its 12 bytes in network order");
    }
}
