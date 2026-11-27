package com.github.auties00.parley.sdp;

import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// RFC 4568 section 6.3.1: the `KDR` value "MUST be a decimal integer in the set {1,2,...,24} ...; leading zeroes
/// MUST NOT be used", and section 6.3.7 makes a line with a malformed mandatory session parameter invalid.
class SdesKdrLeadingZeroTest {
    @ParameterizedTest
    @ValueSource(strings = {"KDR=01", "KDR=05", "KDR=09"})
    @DisplayName("refuses a KDR written with a leading zero")
    void leadingZero(String parameter) {
        var line = SdesCrypto.generate(1, SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80).value() + " " + parameter;
        assertThrows(IllegalArgumentException.class, () -> SdesCrypto.parse(line));
        assertTrue(SdesCrypto.tryParse(line).isEmpty());
    }
}
