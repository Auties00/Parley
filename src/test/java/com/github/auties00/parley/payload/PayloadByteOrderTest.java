package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// RTP payloads are in network byte order whatever the order a caller's `ByteBuffer` is set to read multi-byte
/// values in, which is a property of the view, not of the bytes. The public payload methods that read or write a
/// 16-bit field with the buffer's own `getShort`/`putShort` read or write it byte-swapped when handed a buffer set to
/// little-endian order.
@DisplayName("payload fields are big-endian whatever the buffer's byte order")
class PayloadByteOrderTest {
    @Test
    @DisplayName("TelephoneEvent.writeTo writes the duration in network byte order")
    void telephoneEventWrite() {
        var buffer = ByteBuffer.allocate(TelephoneEvent.SIZE).order(ByteOrder.LITTLE_ENDIAN);
        new TelephoneEvent(5, true, 10, 800).writeTo(buffer);
        // RFC 4733 section 2.3: event 5, E set, volume 10, duration 800 (0x0320)
        assertEquals("058a0320", HexFormat.of().formatHex(buffer.array()));
    }

    @Test
    @DisplayName("TelephoneEvent.parse reads the duration in network byte order")
    void telephoneEventParse() throws PayloadFormatException {
        var payload = ByteBuffer.wrap(HexFormat.of().parseHex("058a0320")).order(ByteOrder.LITTLE_ENDIAN);
        assertEquals(800, TelephoneEvent.parse(payload).duration());
    }

    @Test
    @DisplayName("H265Format.isKeyFrame reads the payload header in network byte order")
    void h265KeyFrame() {
        // A single NAL unit packet of an IDR_W_RADL slice
        var payload = ByteBuffer.wrap(HexFormat.of().parseHex("2601a01122")).order(ByteOrder.LITTLE_ENDIAN);
        assertTrue(PayloadFormat.of(Codec.h265()).isKeyFrame(payload));
    }

    @Test
    @DisplayName("H264Format.isKeyFrame reads STAP-A sizes in network byte order")
    void h264KeyFrame() {
        // A STAP-A holding one 3-byte IDR slice
        var payload = ByteBuffer.wrap(HexFormat.of().parseHex("180003658800")).order(ByteOrder.LITTLE_ENDIAN);
        assertTrue(PayloadFormat.of(Codec.h264()).isKeyFrame(payload));
    }

    @Test
    @DisplayName("Vp8PayloadRewriter writes a 15-bit picture id in network byte order")
    void vp8Rewrite() throws PayloadFormatException {
        // X, S; I; M and picture id 0x1234; then a key frame byte
        var bytes = HexFormat.of().parseHex("90809234001122");
        var payload = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        // The first source keeps its own numbering, so the id is written back unchanged
        new Vp8PayloadRewriter().rewrite(payload);
        assertEquals("90809234001122", HexFormat.of().formatHex(bytes));
    }
}
