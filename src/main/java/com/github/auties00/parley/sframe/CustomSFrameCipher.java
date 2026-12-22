package com.github.auties00.parley.sframe;

/// An [SFrameCipher] the application implements: the AEAD of a [CustomSFrameCipherSuite].
///
/// The context calls it for every frame, so an implementation is on the hot path: it allocates nothing per call and
/// keeps its scratch state in fields.
///
/// @implSpec An implementation reads and writes only the regions of `buffer` and `metadata` it is given and keeps no
/// reference to either after it returns. [#seal(byte[], byte[], int, int, int, byte[], int, int)] writes exactly
/// [#tagLength()] bytes after the plaintext; [#open(byte[], byte[], int, int, int, byte[], int, int)] compares tags in
/// constant time, decrypts only after the tag verified, and reports a failed check by returning `false`, never by
/// throwing. [#tagLength()] returns the suite's tag length. [#wipe()] overwrites every copy of the key the
/// implementation made, including the expanded keys a platform cipher keeps, for instance by re-keying it with zeros.
public non-sealed interface CustomSFrameCipher extends SFrameCipher {
}
