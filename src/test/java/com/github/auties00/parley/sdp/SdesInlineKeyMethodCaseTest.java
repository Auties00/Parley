package com.github.auties00.parley.sdp;

import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// RFC 4568 section 9.2 writes the key method as the ABNF literal `srtp-key-method = "inline"`, which RFC 5234 section
/// 2.3 makes case-insensitive, and section 4 says the values of the tag, crypto-suite, key-params and session-params
/// fields are case-insensitive. A line whose key method is spelled `INLINE:` or `Inline:` is therefore valid and keys
/// a transport like `inline:`, as the `FEC_KEY` check of the same class already reads it.
class SdesInlineKeyMethodCaseTest {
    @ParameterizedTest
    @ValueSource(strings = {"INLINE:", "Inline:", "iNlInE:"})
    @DisplayName("reads a key method spelled in any case")
    void keyMethodCase(String method) {
        var reference = SdesCrypto.generate(1, SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80);
        var key = Base64.getEncoder().encodeToString(reference.keySalt());
        var line = "1 AES_CM_128_HMAC_SHA1_80 " + method + key;
        var parsed = SdesCrypto.tryParse(line);
        assertTrue(parsed.isPresent(), "the line " + method + "<key> is a valid a=crypto value");
        assertArrayEquals(reference.keySalt(), parsed.get().keySalt());
    }
}
