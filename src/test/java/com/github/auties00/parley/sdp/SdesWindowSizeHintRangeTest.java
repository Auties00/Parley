package com.github.auties00.parley.sdp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.OptionalInt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// RFC 4568 section 9.2 bounds `WSH` only from below (`minimum value is 64`), so a line with a hint beyond the int
/// range is valid and keyable, and its hint reads as [Integer#MAX_VALUE].
@DisplayName("SdesCrypto accepts a window size hint of any length")
class SdesWindowSizeHintRangeTest {
    private static final String KEY = "WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz";

    @ParameterizedTest
    @DisplayName("a WSH above the int range keeps the line valid and keyable and saturates the hint")
    @ValueSource(strings = {"2147483648", "4294967296", "99999999999999999999"})
    void largeHint(String hint) {
        var line = "1 AES_CM_128_HMAC_SHA1_80 inline:" + KEY + " WSH=" + hint;
        assertEquals(OptionalInt.of(Integer.MAX_VALUE), SdesCrypto.parse(line).windowSizeHint());
        assertTrue(SdesCrypto.tryParse(line).isPresent(), "the valid line was skipped");
    }

    @ParameterizedTest
    @DisplayName("a WSH of up to ten digits that fits an int keeps the line valid and reads back unchanged")
    @ValueSource(strings = {"64", "1000000000", "2147483647"})
    void fittingHint(String hint) {
        var line = "1 AES_CM_128_HMAC_SHA1_80 inline:" + KEY + " WSH=" + hint;
        assertEquals(OptionalInt.of(Integer.parseInt(hint)), SdesCrypto.parse(line).windowSizeHint());
    }
}
