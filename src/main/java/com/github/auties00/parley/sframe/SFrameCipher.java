package com.github.auties00.parley.sframe;

/// The AEAD of one SFrame key, `AEAD.Encrypt` and `AEAD.Decrypt` of RFC 9605 section 4.4, working in place on the bytes
/// of a frame.
///
/// An SFrame ciphertext is the header followed by the encrypted frame and the tag. The context writes the header,
/// forms the nonce from the salt and the counter, and hands the cipher the header and the frame where they lie, so the
/// associated data (the header, then the application's metadata) is read where it is and nothing is copied:
///
/// ```text
/// headerOffset
/// |  header  |  plaintext or ciphertext  |  tag (tagLength())  |
///            ^ headerOffset + headerLength
/// ```
///
/// The built-in ciphers are those of the [standard suites][SFrameCipherSuite.Standard]: AES-CTR with HMAC-SHA256 as
/// RFC 9605 section 4.5.1 composes them, and AES-GCM. A [CustomSFrameCipher] is the AEAD of a
/// [custom suite][CustomSFrameCipherSuite].
///
/// # Threading
///
/// A cipher is not thread-safe: a context calls each cipher it owns under that key's lock, one operation at a time.
///
/// @spec https://www.rfc-editor.org/rfc/rfc9605.html#section-4.4 RFC 9605 section 4.4: Encryption Schema
/// @spec https://www.rfc-editor.org/rfc/rfc5116.html RFC 5116: An Interface and Algorithms for Authenticated Encryption
public sealed interface SFrameCipher permits AesCtrHmacSFrameCipher, AesGcmSFrameCipher, CustomSFrameCipher {
    /// {@return the bytes the cipher appends to a plaintext, `AEAD.Nt`}
    int tagLength();

    /// Encrypts a plaintext in place and appends the tag after it.
    ///
    /// The associated data is the `headerLength` bytes at `headerOffset`, followed by the `metadataLength` bytes of
    /// `metadata` at `metadataOffset`.
    ///
    /// @param nonce           the nonce, exactly the suite's nonce length; read, not kept
    /// @param buffer          the header, followed by the plaintext and room for the tag
    /// @param headerOffset    the index of the first byte of the header
    /// @param headerLength    the length of the header
    /// @param plaintextLength the length of the plaintext, which starts right after the header
    /// @param metadata        the application's metadata; an empty array when there is none
    /// @param metadataOffset  the index of the first byte of the metadata
    /// @param metadataLength  the length of the metadata
    void seal(byte[] nonce, byte[] buffer, int headerOffset, int headerLength, int plaintextLength,
              byte[] metadata, int metadataOffset, int metadataLength);

    /// Authenticates a ciphertext and its tag and, if they verify, decrypts the ciphertext in place.
    ///
    /// On success the plaintext occupies the `ciphertextLength - tagLength()` bytes after the header. On failure the
    /// bytes of the ciphertext and tag are unspecified, and the caller discards them.
    ///
    /// @param nonce            the nonce, exactly the suite's nonce length
    /// @param buffer           the header, followed by the ciphertext and its tag
    /// @param headerOffset     the index of the first byte of the header
    /// @param headerLength     the length of the header
    /// @param ciphertextLength the length of the ciphertext and its tag together
    /// @param metadata         the application's metadata; an empty array when there is none
    /// @param metadataOffset   the index of the first byte of the metadata
    /// @param metadataLength   the length of the metadata
    /// @return whether the tag verified; `false` also when `ciphertextLength` is shorter than the tag
    boolean open(byte[] nonce, byte[] buffer, int headerOffset, int headerLength, int ciphertextLength,
                 byte[] metadata, int metadataOffset, int metadataLength);

    /// Overwrites the key and any state derived from it; the cipher is unusable afterwards, and a second call has no
    /// effect.
    void wipe();
}
