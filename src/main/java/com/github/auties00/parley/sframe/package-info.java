/// Provides SFrame (RFC 9605): end-to-end encryption of media frames, in place, for calls whose media crosses a
/// selective forwarding unit or a relay that must route it without reading it.
///
/// [SFrameContext] holds the keys of one cipher suite by key identifier and encrypts and decrypts frames, with a
/// replay window per key and key rotation with a grace period. [SFrameTransform] plugs a context into the RTP streams
/// and jitter buffers, and into a peer connection's senders and receivers, per packet or per frame. The keys come from
/// the application's own key management (sender keys exchanged over an end-to-end secure channel, MLS, or any other),
/// as [SFrameBaseKey]s.
///
/// The defaults are exactly RFC 9605: the five cipher suites of its section 4.5 ([SFrameCipherSuite.Standard]), the
/// header of its section 4.3 ([SFrameHeaderCodec#rfc9605()]) and the key schedule of its section 4.4.2
/// ([SFrameKeySchedule#rfc9605()]). The three places the RFC leaves to the application each take an implementation of
/// its own through a `Custom` interface: a [cipher suite][CustomSFrameCipherSuite] the IANA registry adds later or a
/// private-use one with its [cipher][CustomSFrameCipher], a [header layout][CustomSFrameHeaderCodec], and a
/// [key derivation][CustomSFrameKeySchedule].
///
/// Unless otherwise noted, passing `null` to a method or constructor of a type in this package throws
/// [NullPointerException].
///
/// @spec https://www.rfc-editor.org/rfc/rfc9605.html RFC 9605: Secure Frame (SFrame): Lightweight Authenticated Encryption for Real-Time Media
package com.github.auties00.parley.sframe;
