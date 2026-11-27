package com.github.auties00.parley.sdp;

import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// RFC 4568 section 6.3.6: the `WSH` value "is a decimal integer; leading zeroes MUST NOT be used", and section 6.3.7
/// makes a line with a malformed mandatory session parameter invalid, as section 6.3.1 does for `KDR`.
class SdesWshLeadingZeroTest {
    @ParameterizedTest
    @ValueSource(strings = {"WSH=064", "WSH=0128", "WSH=00001024"})
    @DisplayName("refuses a WSH written with a leading zero")
    void leadingZero(String parameter) {
        var line = SdesCrypto.generate(1, SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80).value() + " " + parameter;
        assertThrows(IllegalArgumentException.class, () -> SdesCrypto.parse(line));
        assertTrue(SdesCrypto.tryParse(line).isEmpty());
    }
}
