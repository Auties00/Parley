package com.github.auties00.parley.sframe;

/// Writes and reads the header that starts every SFrame ciphertext: the key identifier (KID) and the counter (CTR),
/// both unsigned 64-bit values.
///
/// [#rfc9605()], the default, is the header of RFC 9605 section 4.3: a config byte whose two nibbles carry a value
/// from 0 to 7 directly, or the length of a big-endian value of 1 to 8 bytes that follows, the KID first:
///
/// ```text
///  0 1 2 3 4 5 6 7
/// +-+-+-+-+-+-+-+-+------------+------------+
/// |X|  K  |Y|  C  |   KID...   |   CTR...   |
/// +-+-+-+-+-+-+-+-+------------+------------+
/// ```
///
/// Every value is written in its shortest form, as the RFC requires, and a header that is not (a value below 8 in
/// the extended form, or an extended value with a leading zero byte) is malformed, as is one cut short. A
/// [CustomSFrameHeaderCodec] writes another layout, for an application that agreed on one; its ciphertexts are then
/// not RFC 9605 ones.
///
/// The header is always authenticated, as associated data: a codec decides only how the two values are written.
///
/// @spec https://www.rfc-editor.org/rfc/rfc9605.html#section-4.3 RFC 9605 section 4.3: SFrame Header
public sealed interface SFrameHeaderCodec permits Rfc9605HeaderCodec, CustomSFrameHeaderCodec {
    /// {@return the codec of RFC 9605 section 4.3, the default}
    static SFrameHeaderCodec rfc9605() {
        return Rfc9605HeaderCodec.INSTANCE;
    }

    /// {@return the longest header the codec writes, in bytes, the headroom an encryption needs}
    int maxLength();

    /// {@return the length of the header of `keyId` and `counter`}
    ///
    /// @param keyId   the key identifier, unsigned
    /// @param counter the counter, unsigned
    int encodedLength(long keyId, long counter);

    /// Writes the header of `keyId` and `counter` into `buffer` at `offset`.
    ///
    /// @param keyId   the key identifier, unsigned
    /// @param counter the counter, unsigned
    /// @param buffer  where the header goes, with room for [#encodedLength(long, long)] bytes from `offset`
    /// @param offset  the index of the first byte of the header
    /// @return the length of the header
    int encode(long keyId, long counter, byte[] buffer, int offset);

    /// {@return the length of the header at `offset`, or `-1` if it is malformed or longer than `available` bytes}
    ///
    /// @param buffer    the bytes
    /// @param offset    the index of the first byte of the header
    /// @param available the bytes from `offset` that belong to the ciphertext, non-negative
    int decodedLength(byte[] buffer, int offset, int available);

    /// {@return the key identifier of the header at `offset`, unsigned}
    ///
    /// Defined only for a header [#decodedLength(byte[], int, int)] accepted.
    ///
    /// @param buffer the bytes
    /// @param offset the index of the first byte of the header
    long keyId(byte[] buffer, int offset);

    /// {@return the counter of the header at `offset`, unsigned}
    ///
    /// Defined only for a header [#decodedLength(byte[], int, int)] accepted.
    ///
    /// @param buffer the bytes
    /// @param offset the index of the first byte of the header
    long counter(byte[] buffer, int offset);
}
