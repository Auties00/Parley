package com.github.auties00.parley.sdp;

import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// RFC 4568 allows an MKI of 1 to 128 bytes whose value is any decimal integer that fits in them, so an MKI of 8 bytes
/// or more can hold a value above `Long.MAX_VALUE`; such a line is a valid attribute that is only not keyable.
class SdesLargeMkiValueTest {
    @ParameterizedTest
    @ValueSource(strings = {"9223372036854775808:8", "18446744073709551615:8", "18446744073709551616:9",
            "340282366920938463463374607431768211455:16"})
    @DisplayName("parses a valid MKI whose value does not fit in a long and writes it back unchanged")
    void largeMki(String mki) {
        var line = SdesCrypto.generate(1, SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80).value() + "|2^20|" + mki;
        var parsed = assertDoesNotThrow(() -> SdesCrypto.parse(line), "the MKI " + mki);
        assertEquals(line, parsed.value());
        assertFalse(parsed.isKeyable());
        assertInstanceOf(SdpAttribute.Crypto.class, SdpAttribute.parse("crypto:" + line));
    }

    @ParameterizedTest
    @ValueSource(strings = {"18446744073709551616:8", "256:1"})
    @DisplayName("rejects an MKI whose value does not fit in its length")
    void overflowingMki(String mki) {
        var line = SdesCrypto.generate(1, SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80).value() + "|" + mki;
        assertThrows(IllegalArgumentException.class, () -> SdesCrypto.parse(line));
    }

    @Test
    @DisplayName("rejects an MKI value with more digits than the longest field holds")
    void oversizedMki() {
        var line = SdesCrypto.generate(1, SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80).value() + "|"
                + "9".repeat(310) + ":128";
        assertThrows(IllegalArgumentException.class, () -> SdesCrypto.parse(line));
    }
}
