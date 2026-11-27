package com.github.auties00.parley.sdp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// RFC 4568 sections 6.1 and 9.2: `lifetime = ["2^"] 1*(DIGIT)`, `mki-value = 1*DIGIT`, `mki-length = 1*3DIGIT`, and
/// "if the lifetime is too large or otherwise invalid, then the entire crypto attribute MUST be considered invalid". A
/// sign or a non-ASCII digit is not a DIGIT, so such a line must be refused by `parse` and skipped by `tryParse`.
@DisplayName("SdesCrypto refuses key parameters whose numbers are not ASCII digits")
class SdesKeyParameterDigitsTest {
    private static final String KEY = "WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz";

    @ParameterizedTest
    @DisplayName("a lifetime with a sign or non-ASCII digits makes the attribute invalid")
    @ValueSource(strings = {"+1000", "\u0661\u0660\u0660\u0660", "2^+20", "2^\u0662\u0660", "\uFF11\uFF10\uFF10"})
    void lifetime(String lifetime) {
        var line = "1 AES_CM_128_HMAC_SHA1_80 inline:" + KEY + "|" + lifetime;
        assertTrue(SdesCrypto.tryParse(line).isEmpty(), "tryParse accepted the invalid lifetime " + lifetime);
        assertThrows(IllegalArgumentException.class, () -> SdesCrypto.parse(line));
    }

    @ParameterizedTest
    @DisplayName("an MKI with a sign or non-ASCII digits is malformed")
    @ValueSource(strings = {"+1:4", "1:+4", "\u0661:4", "1:\u0664"})
    void mki(String mki) {
        var line = "1 AES_CM_128_HMAC_SHA1_80 inline:" + KEY + "|" + mki;
        assertThrows(IllegalArgumentException.class, () -> SdesCrypto.parse(line));
    }
}
