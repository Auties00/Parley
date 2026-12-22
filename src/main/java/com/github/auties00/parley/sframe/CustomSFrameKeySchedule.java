package com.github.auties00.parley.sframe;

/// An [SFrameKeySchedule] the application implements, for a session whose parties agreed on another derivation of
/// the per-identifier key and salt than that of RFC 9605 section 4.4.2.
///
/// @implSpec An implementation returns a key of exactly the suite's key length and a salt of exactly its nonce length,
/// which the context checks; derives distinct material for distinct key identifiers under one base key, so two
/// identifiers never share a key and nonce; keeps no copy of the base key or of what it returns; and wipes its
/// intermediate secrets before returning.
///
/// @spec https://www.rfc-editor.org/rfc/rfc9605.html#section-4.4.2 RFC 9605 section 4.4.2: Key Derivation
public non-sealed interface CustomSFrameKeySchedule extends SFrameKeySchedule {
}
