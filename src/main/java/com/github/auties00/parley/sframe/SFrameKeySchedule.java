package com.github.auties00.parley.sframe;

/// Derives the key and salt of one key identifier from its base key.
///
/// [#rfc9605()], the default, is the derivation of RFC 9605 section 4.4.2:
///
/// ```text
/// sframe_secret = HKDF-Extract("", base_key)
/// sframe_key    = HKDF-Expand(sframe_secret, "SFrame 1.0 Secret key "  + KID + cipher_suite, AEAD.Nk)
/// sframe_salt   = HKDF-Expand(sframe_secret, "SFrame 1.0 Secret salt " + KID + cipher_suite, AEAD.Nn)
/// ```
///
/// where `KID` is the key identifier as an 8-byte big-endian integer, `cipher_suite` the suite identifier as a
/// 2-byte big-endian integer, and HKDF runs on the suite's hash. Binding the identifier and the suite into the labels
/// gives every key identifier, and every suite, its own key and salt even under one base key. A
/// [CustomSFrameKeySchedule] derives them another way, for an application that agreed on one.
///
/// A context runs its schedule once per key it adds, never per frame.
///
/// @spec https://www.rfc-editor.org/rfc/rfc9605.html#section-4.4.2 RFC 9605 section 4.4.2: Key Derivation
/// @spec https://www.rfc-editor.org/rfc/rfc5869.html RFC 5869: HMAC-based Extract-and-Expand Key Derivation Function (HKDF)
public sealed interface SFrameKeySchedule permits Rfc9605KeySchedule, CustomSFrameKeySchedule {
    /// {@return the schedule of RFC 9605 section 4.4.2, the default}
    static SFrameKeySchedule rfc9605() {
        return Rfc9605KeySchedule.INSTANCE;
    }

    /// {@return the key and salt of `keyId` under `baseKey`, new material the caller owns}
    ///
    /// @param suite   the cipher suite, whose key and nonce lengths the result has
    /// @param keyId   the key identifier, unsigned
    /// @param baseKey the base key, read and not kept
    SFrameDerivedKey derive(SFrameCipherSuite suite, long keyId, SFrameBaseKey baseKey);
}
