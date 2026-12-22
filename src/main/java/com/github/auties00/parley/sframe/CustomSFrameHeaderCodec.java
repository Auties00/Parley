package com.github.auties00.parley.sframe;

/// An [SFrameHeaderCodec] the application implements, for a session whose parties agreed on a header layout other
/// than that of RFC 9605 section 4.3.
///
/// The context calls it for every frame, so an implementation allocates nothing per call.
///
/// @implSpec An implementation is stateless or thread-safe, since a context calls it from every thread that encrypts
/// or decrypts. Encoding is injective: two different pairs of key identifier and counter never encode to the same
/// bytes, and [SFrameHeaderCodec#decodedLength(byte[], int, int)] accepts exactly the headers
/// [SFrameHeaderCodec#encode(long, long, byte[], int)] writes, so decoding returns the pair that was encoded and an
/// attacker cannot give one ciphertext two readings. It reads no byte past `available`, returns `-1` rather than
/// throwing for malformed input, and [SFrameHeaderCodec#maxLength()] returns a constant of at most 255 that no
/// encoding exceeds.
///
/// @spec https://www.rfc-editor.org/rfc/rfc9605.html#section-4.3 RFC 9605 section 4.3: SFrame Header
public non-sealed interface CustomSFrameHeaderCodec extends SFrameHeaderCodec {
}
