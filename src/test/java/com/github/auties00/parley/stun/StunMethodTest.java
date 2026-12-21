package com.github.auties00.parley.stun;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("STUN methods as values")
class StunMethodTest {
    @Test
    @DisplayName("returns the RFC constants for their numbers, one cached method for any other, and compares by number")
    void constants() throws StunFormatException {
        assertSame(StunMethod.BINDING, StunMethod.of(0x001));
        assertSame(StunMethod.ALLOCATE, StunMethod.of(0x003));
        assertSame(StunMethod.CHANNEL_BIND, StunMethod.of(0x009));
        var other = StunMethod.of(0x2A5);
        assertSame(other, StunMethod.of(0x2A5));
        assertNotSame(other, new StunMethod(0x2A5));
        assertEquals(other, new StunMethod(0x2A5));
        assertEquals(new StunMethod(0x003), StunMethod.ALLOCATE);
        var decoded = StunMessage.decode(StunMessage.request(new StunMethod(0x2A5), List.of()).encode(false),
                StunDialect.RFC8489);
        assertSame(other, decoded.method(), "decoding a method allocates none");
    }

    @Test
    @DisplayName("names the RFC methods and prints any other in hexadecimal")
    void names() {
        assertEquals("BINDING", StunMethod.BINDING.toString());
        assertEquals("CREATE_PERMISSION", StunMethod.CREATE_PERMISSION.toString());
        assertEquals("0x2a5", StunMethod.of(0x2A5).toString());
    }

    @ParameterizedTest
    @ValueSource(ints = {-1, 0x1000, 0xFFFF})
    @DisplayName("refuses numbers that do not fit in twelve bits")
    void range(int code) {
        assertThrows(IllegalArgumentException.class, () -> StunMethod.of(code));
    }

    @ParameterizedTest
    @ValueSource(ints = {0x000, 0x002, 0x080, 0x200, 0x2A5, 0xFFF})
    @DisplayName("decodes a method no RFC defines instead of refusing the message")
    void decodesUnknown(int code) throws StunFormatException {
        var message = StunMessage.of(StunClass.REQUEST, StunMethod.of(code), StunTransactionId.random(), List.of());
        var decoded = StunMessage.decode(message.encode(true));
        assertEquals(code, decoded.method().code());
        assertEquals(message.transactionId(), decoded.transactionId());
    }

    @Test
    @DisplayName("reads the request type 0x0A45 as method 0x2A5, a type whose first byte RFC 7983 does not give STUN")
    void firstByteOutsideRfc7983() throws StunFormatException {
        var encoded = StunMessage.request(StunMethod.of(0x2A5), List.of()).encode(false);
        assertEquals(0x0A45, encoded.getShort(0) & 0xFFFF);
        assertFalse(StunMessage.isStun(encoded));
        assertTrue(StunMessage.isStun(encoded, StunDialect.RFC8489));
        assertEquals(StunMethod.of(0x2A5), StunMessage.decode(encoded).method());
        var dtls = ByteBuffer.allocate(40).put(0, (byte) 0x40);
        assertFalse(StunMessage.isStun(dtls, StunDialect.RFC8489));
    }

    @ParameterizedTest
    @CsvSource({"0x000, 0", "0x07F, 0", "0x080, 2", "0x0FF, 2", "0x100, 4", "0x3FF, 14", "0x400, 16", "0x4FF, 18",
            "0x500, 20", "0xFFF, 62"})
    @DisplayName("gives only the methods up to 0x0FF a first byte RFC 7983 gives STUN")
    void firstByteRanges(String hex, int firstByte) {
        var code = Integer.decode(hex);
        for (var messageClass : StunClass.values()) {
            var encoded = StunMessage.of(messageClass, StunMethod.of(code), StunTransactionId.random(), List.of())
                    .encode(false);
            var actual = encoded.get(0) & 0xFF;
            assertEquals(firstByte, actual & ~1, "the first byte of " + messageClass + " " + hex);
            assertEquals(code <= 0x0FF, StunMessage.isStun(encoded), "RFC 7983 STUN for " + messageClass + " " + hex);
        }
    }
}
