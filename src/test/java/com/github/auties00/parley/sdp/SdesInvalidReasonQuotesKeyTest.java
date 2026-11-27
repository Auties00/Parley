package com.github.auties00.parley.sdp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/// [SdpAttribute.Invalid] promises that "no `reason` quotes the value" of a `crypto` attribute, whose value holds an
/// SRTP master key: a malformed `a=crypto` line must be rejected with a reason that leaves its key material out, as
/// its `toString()` leaves the value out.
class SdesInvalidReasonQuotesKeyTest {
    /// The base64 of "SECRET-MASTER-KEY", the key material each malformed line carries somewhere.
    private static final String SECRET = "U0VDUkVULU1BU1RFUi1LRVk";

    @ParameterizedTest
    @ValueSource(strings = {
            "1 inline:" + SECRET + " inline:x",
            "1 AES_CM_128_HMAC_SHA1_80 inline:QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNk|" + SECRET,
            "1 AES_CM_128_HMAC_SHA1_80 inline:QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNk|" + SECRET + ":4",
            "1 AES_CM_128_HMAC_SHA1_80 inline:QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNk KDR=inline:" + SECRET,
            "1 AES_CM_128_HMAC_SHA1_80 inline:QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNk WSH=inline:" + SECRET})
    @DisplayName("the reason of a malformed crypto line does not quote its key material")
    void reasonLeavesKeyOut(String value) {
        var attribute = assertInstanceOf(SdpAttribute.Invalid.class, SdpAttribute.parse("crypto:" + value));
        assertFalse(attribute.reason().contains(SECRET), "reason: " + attribute.reason());
        assertFalse(attribute.toString().contains(SECRET), "toString: " + attribute);
    }
}
