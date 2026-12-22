package com.github.auties00.parley.sframe;

/// The counters of an [SFrameContext] since it was built: what it encrypted and decrypted, and why it refused the
/// ciphertexts it dropped.
///
/// A receiver normally sees only `decrypted` grow. `unknownKey` grows while a key rotation has not reached it yet, or
/// for frames under a key it retired; `authenticationFailures` and `malformed` mean corruption or forgery, and a
/// sudden rise in either, or in `replays`, is a sign of an attack (RFC 9605 section 7.5 suggests watching the rate).
///
/// @param encrypted              the frames encrypted
/// @param decrypted              the ciphertexts that authenticated and were decrypted
/// @param malformed              the ciphertexts dropped because their header was malformed, or they were shorter than
///                               a header and a tag
/// @param unknownKey             the ciphertexts dropped because no decryption key was known for their key identifier,
///                               or it had expired
/// @param authenticationFailures the ciphertexts dropped because their tag did not verify
/// @param replays                the ciphertexts dropped because their counter was seen before, or is older than the
///                               replay window
/// @param expiredKeys            the retired keys removed when their grace period ended, or early because too many
///                               ciphertexts under them failed authentication
/// @spec https://www.rfc-editor.org/rfc/rfc9605.html#section-7 RFC 9605 section 7: Security Considerations
public record SFrameStatistics(long encrypted, long decrypted, long malformed, long unknownKey,
                               long authenticationFailures, long replays, long expiredKeys) {
}
