/// Provides the session description model of RFC 8866: [SessionDescription] and its [MediaDescription]s, made of
/// [SdpLine]s, together with the two attribute families a media transport reads from them, the RTP payload formats
/// ([RtpCodec], RFC 8866 sections 6.6 and 6.15) and the SDES keys ([SdesCrypto], RFC 4568).
///
/// A parsed description keeps every line in order and every value other than an `m=` value verbatim, so the
/// attributes this package does not interpret survive a parse and encode round trip; an `m=` line is kept as its
/// tokens and encoded back with single spaces and without a port count. Every type is immutable. Text that is not a
/// session description fails to parse with the checked [SdpFormatException], since a description is untrusted wire
/// data.
///
/// Unless otherwise noted, passing `null` to a method or constructor of a type in this package throws
/// [NullPointerException].
///
/// @spec https://www.rfc-editor.org/rfc/rfc8866.html RFC 8866: SDP: Session Description Protocol
/// @spec https://www.rfc-editor.org/rfc/rfc4568.html RFC 4568: Session Description Protocol (SDP) Security Descriptions for Media Streams
package com.github.auties00.parley.sdp;
