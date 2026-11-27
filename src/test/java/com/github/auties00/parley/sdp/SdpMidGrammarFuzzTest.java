package com.github.auties00.parley.sdp;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.extension.Mid;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// Covers the agreement between the `a=mid` attribute and the `sdes:mid` header extension: every mid the SDP model
/// accepts can be written in the extension and reads back as itself, so a negotiated mid never fails the wiring of a
/// send stream.
@DisplayName("a=mid grammar")
class SdpMidGrammarFuzzTest {
    private static final String ALPHABET = "abcXYZ019-_.:~!*#é \u0001\u0000\u007F\u0085  "
            + "　​\uD800􏰀\uDFFF ";

    @ParameterizedTest
    @ValueSource(strings = {"x y", "a\u0001b", "\u007F", "a\u0085", "a b", "　", "a\uD800b", "\uDC00",
            "a\uD83D"})
    @DisplayName("refuses a mid the header extension cannot carry")
    void refused(String id) {
        assertThrows(IllegalArgumentException.class, () -> new SdpAttribute.Mid(id));
        assertInstanceOf(SdpAttribute.Invalid.class, SdpAttribute.parse("mid:" + id));
    }

    @ParameterizedTest
    @ValueSource(strings = {"0", "audio", "video-1", "a.b:c", "média", "😀", "~*!#"})
    @DisplayName("accepts a mid the header extension carries")
    void accepted(String id) throws RtpFormatException {
        var mid = new Mid(assertInstanceOf(SdpAttribute.Mid.class, SdpAttribute.parse("mid:" + id)).id());
        assertEquals(id, Mid.parse(mid.encode()).value());
    }

    @Test
    @DisplayName("writes every parsed mid in the header extension and reads it back")
    void fuzz() {
        var random = FuzzInputs.random(0x4D1DL);
        for (var round = 0; round < FuzzInputs.iterations(20_000); round++) {
            var length = random.nextInt(1, 18);
            var builder = new StringBuilder();
            for (var i = 0; i < length; i++) {
                var c = random.nextInt(4) == 0 ? (char) random.nextInt(0x10000)
                        : ALPHABET.charAt(random.nextInt(ALPHABET.length()));
                // a line break ends the SDP line, which the parser refuses before the attribute is read
                builder.append(c == 0x0D || c == 0x0A ? 'x' : c);
            }
            var id = builder.toString();
            if (SdpAttribute.parse("mid:" + id) instanceof SdpAttribute.Mid parsed) {
                var value = parsed.id();
                assertDoesNotThrow(() -> assertEquals(value, Mid.parse(new Mid(value).encode()).value()),
                        () -> "mid " + value.chars().mapToObj(Integer::toHexString).toList());
            }
        }
    }
}
