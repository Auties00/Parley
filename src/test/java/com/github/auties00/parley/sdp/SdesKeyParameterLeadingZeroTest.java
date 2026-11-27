package com.github.auties00.parley.sdp;

import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// RFC 4568 forbids leading zeroes in every decimal number of an `a=crypto` line, not only in the `KDR` and `WSH`
/// session parameters: section 4.1 for the tag ("leading zeroes MUST NOT be used"), and section 6.1 for the
/// lifetime ("leading zeroes MUST NOT be used"; a lifetime "otherwise invalid" makes "the entire crypto attribute"
/// invalid), the MKI value ("leading zeroes MUST NOT be used in the integer representation") and the MKI length
/// ("leading zeroes MUST NOT be used").
class SdesKeyParameterLeadingZeroTest {
    @ParameterizedTest
    @ValueSource(strings = {"tag", "lifetime", "lifetime exponent", "mki value", "mki length"})
    @DisplayName("refuses a tag, lifetime or MKI written with a leading zero")
    void leadingZero(String field) {
        var valid = SdesCrypto.generate(1, SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80).value();
        var line = switch (field) {
            case "tag" -> "0" + valid;
            case "lifetime" -> valid + "|01024";
            case "lifetime exponent" -> valid + "|2^020";
            case "mki value" -> valid + "|2^20|01:4";
            default -> valid + "|2^20|1:04";
        };
        assertThrows(IllegalArgumentException.class, () -> SdesCrypto.parse(line), "a " + field + " with a leading zero");
        assertTrue(SdesCrypto.tryParse(line).isEmpty());
    }
}
