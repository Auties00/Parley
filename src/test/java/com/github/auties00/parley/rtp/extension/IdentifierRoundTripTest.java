package com.github.auties00.parley.rtp.extension;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.rtp.RtpFormatException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// Covers the write/parse round trip of the identifier elements (round 32 finding 1): a value the constructor accepts
/// reads back as itself, and one whose bytes would read back as another identifier, or not at all, is refused.
@DisplayName("identifier element round trip")
class IdentifierRoundTripTest {
    @ParameterizedTest
    @ValueSource(strings = {"a\u0000", "\u0000", "\uD800", "a\uDC00b", "a b", "a\tb", "\u00A0", "a\u0007"})
    @DisplayName("refuses a mid whose bytes do not read back as the same mid")
    void midRefused(String value) {
        assertThrows(IllegalArgumentException.class, () -> new Mid(value));
    }

    @ParameterizedTest
    @ValueSource(strings = {"a\u0000", "\u0000", "\uD800", "h.1", "a b", "\u00E9", "~h"})
    @DisplayName("refuses a rid or repaired rid outside the rid-id grammar")
    void ridRefused(String value) {
        assertThrows(IllegalArgumentException.class, () -> new RtpStreamId(value));
        assertThrows(IllegalArgumentException.class, () -> new RepairedRtpStreamId(value));
    }

    @ParameterizedTest
    @ValueSource(strings = {"0", "audio", "video-1", "m\u00E9dia", "\uD83D\uDE00", "a.b:c"})
    @DisplayName("reads back every mid it accepts")
    void midRoundTrip(String value) throws RtpFormatException {
        var mid = new Mid(value);
        assertEquals(mid, Mid.parse(mid.encode()));
    }

    @ParameterizedTest
    @ValueSource(strings = {"h", "q", "layer_1", "A-b_9"})
    @DisplayName("reads back every rid it accepts")
    void ridRoundTrip(String value) throws RtpFormatException {
        var rid = new RtpStreamId(value);
        assertEquals(rid, RtpStreamId.parse(rid.encode()));
        var repaired = new RepairedRtpStreamId(value);
        assertEquals(repaired, RepairedRtpStreamId.parse(repaired.encode()));
    }

    @Test
    @DisplayName("refuses received values outside the grammar with RtpFormatException")
    void parseRefused() {
        assertThrows(RtpFormatException.class, () -> Mid.parse(ByteBuffer.wrap(new byte[]{'a', 0, 'b'})));
        assertThrows(RtpFormatException.class, () -> Mid.parse(ByteBuffer.wrap(new byte[]{'a', ' ', 'b'})));
        assertThrows(RtpFormatException.class, () -> RtpStreamId.parse(ByteBuffer.wrap(new byte[]{'h', '.'})));
        assertThrows(RtpFormatException.class,
                () -> RepairedRtpStreamId.parse(ByteBuffer.wrap(new byte[]{(byte) 0xC3, (byte) 0xA9})));
    }

    @Test
    @DisplayName("fuzz: every random string either is refused or reads back as itself")
    void fuzz() throws RtpFormatException {
        var random = FuzzInputs.random(0x3201);
        for (var i = 0; i < FuzzInputs.iterations(20_000); i++) {
            var chars = new char[1 + random.nextInt(8)];
            for (var j = 0; j < chars.length; j++) {
                // biased towards the edge cases: zero, controls, ASCII, surrogates
                chars[j] = switch (random.nextInt(5)) {
                    case 0 -> (char) random.nextInt(0x20);
                    case 1, 2 -> (char) (0x20 + random.nextInt(0x60));
                    case 3 -> (char) (0xD800 + random.nextInt(0x800));
                    default -> (char) random.nextInt(0x10000);
                };
            }
            var value = new String(chars);
            check(value, Mid::new, Mid::parse);
            check(value, RtpStreamId::new, RtpStreamId::parse);
            check(value, RepairedRtpStreamId::new, RepairedRtpStreamId::parse);
        }
    }

    @FunctionalInterface
    private interface Parser<T> {
        T parse(ByteBuffer value) throws RtpFormatException;
    }

    private static <T extends HeaderExtension> void check(String value, Function<String, T> constructor,
                                                          Parser<T> parser) throws RtpFormatException {
        T element;
        try {
            element = constructor.apply(value);
        } catch (IllegalArgumentException refused) {
            return;
        }
        assertEquals(element, parser.parse(element.encode()), () -> "value " + value.chars()
                .mapToObj(Integer::toHexString).toList());
    }
}
