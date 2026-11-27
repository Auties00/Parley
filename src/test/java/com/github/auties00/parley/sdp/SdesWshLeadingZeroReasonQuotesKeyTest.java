package com.github.auties00.parley.sdp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// [SdpAttribute.Invalid] promises that no `reason` quotes the value of a `crypto` attribute, and `SdesCrypto`
/// redacts every session parameter that carries `inline:` key material from its messages, the `WSH` leading-zero
/// check included.
class SdesWshLeadingZeroReasonQuotesKeyTest {
    /// The base64 of "SECRET-MASTER-KEY", the key material the malformed parameter carries.
    private static final String SECRET = "U0VDUkVULU1BU1RFUi1LRVk";

    /// A valid AES_CM_128_HMAC_SHA1_80 key and salt, 30 bytes.
    private static final String KEY = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNk";

    @Test
    @DisplayName("the reason of a WSH parameter with a leading zero does not quote its key material")
    void reasonLeavesKeyOut() {
        var value = "1 AES_CM_128_HMAC_SHA1_80 inline:" + KEY + " WSH=0inline:" + SECRET;
        var attribute = assertInstanceOf(SdpAttribute.Invalid.class, SdpAttribute.parse("crypto:" + value));
        assertFalse(attribute.reason().contains(SECRET), "reason: " + attribute.reason());
        assertFalse(attribute.toString().contains(SECRET), "toString: " + attribute);
        var exception = assertThrows(IllegalArgumentException.class, () -> SdesCrypto.parse(value));
        assertFalse(exception.getMessage().contains(SECRET), "message: " + exception.getMessage());
    }
}
