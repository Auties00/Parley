package com.github.auties00.parley.sframe;

/// An [SFrameCipherSuite] the application implements: one the IANA "SFrame Cipher Suites" registry adds after RFC
/// 9605, or one in its private-use range (`0xF000` to `0xFFFF`) that every party of a session agreed on.
///
/// A context reads the sizes once, when it is built, and calls [#newCipher(SFrameDerivedKey)] once per key it adds,
/// never per frame.
///
/// @implSpec An implementation returns constants from every size method: an identifier from `0x0001` to `0xFFFF`, a
/// key length of at least 16 bytes, a nonce length of at least 8 bytes (a shorter nonce would drop counter bits and
/// repeat nonces under one key, which breaks every AEAD), a tag of at least 4 bytes, and the HMAC algorithm and hash
/// length of the hash its key schedule runs on. [#newCipher(SFrameDerivedKey)] returns a new
/// [cipher][CustomSFrameCipher] per call, never a shared one, since a context uses each cipher under its own lock;
/// the context checks the sizes and refuses a suite that breaks them.
///
/// @spec https://www.rfc-editor.org/rfc/rfc9605.html#section-8.1 RFC 9605 section 8.1: SFrame Cipher Suites
public non-sealed interface CustomSFrameCipherSuite extends SFrameCipherSuite {
}
